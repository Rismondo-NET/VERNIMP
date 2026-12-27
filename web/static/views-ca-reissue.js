// Replace certificates: new ones for many at once, chosen in the certificate list or on the page of a CA. The page
// shows what happens before the start and how far it is afterwards.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, title, panel, chip, button, linkButton, facts, date, may, toast, openModal, closeModal, put, $ } = V.ui;
  const api = V.api;
  const keyName = (key) => key ? V.ui.keyName(key) : 'as before';
  const count = (n, what = 'certificate') => `${n} ${what}${n === 1 ? '' : 's'}`;
  const href = (id) => '#settings/ca/reissue/' + encodeURIComponent(id);
  const CHOOSE = '#certificates/replace';
  const progressHref = (id) => `${CHOOSE}/${encodeURIComponent(id)}`;
  const allowed = () => may('manage') && !api.isSample();
  const certificateHref = (item) => '#certificates/' + encodeURIComponent(item.certificateId);
  const link = (item) => html`<a class="break" href="${certificateHref(item)}">${item.name}</a> ${V.parts.tag(item.environment)}`;
  const isOpen = (r) => r?.state === 'running' || r?.state === 'paused';

  /** The calls for the certificates of one CA, or without one for a selection from any CA. */
  const callsOf = (ca) => ca
    ? { params: { id: ca }, review: 'reviewCAReissue', start: 'startCAReissue', reauth: 'reauthCAReissue' }
    : { params: {}, review: 'reviewReplacement', start: 'startReplacement', reauth: 'reauthReplacement' };

  // The list under review and its selection. It survives a look at another page. The start refuses what changed since.
  let review = null;
  // The certificates that the certificate list showed when the person came from there.
  let picked = null;
  const person = () => `${V.app.session.user.id} ${V.app.session.activeTenantId || ''}`;
  const reviewed = (ca) => review?.ca === (ca?.id || '') && review.person === person() ? review : null;
  const pickedNow = () => picked?.person === person() ? picked.ids : null;

  const STATES = {
    needs: ['warning', 'Needs you'],
    waiting: ['neutral', 'Waiting'], ordering: ['info', 'Ordering'], attention: ['warning', 'Needs attention'], failed: ['error', 'Order failed'],
    window: ['neutral', 'Waiting for its window'], delivering: ['info', 'Delivering'], done: ['success', 'Replaced'], superseded: ['neutral', 'Superseded'], renewed: ['success', 'Already renewed'],
    skipped: ['warning', 'Left out'], stopped: ['neutral', 'Not replaced'],
  };
  const ORDER = ['needs', 'failed', 'attention', 'skipped', 'delivering', 'ordering', 'window', 'waiting', 'stopped', 'superseded', 'renewed', 'done'];
  // What the list can be narrowed to, in the order a person asks for it. The server says which one a certificate belongs to.
  const GROUPS = [['needs', 'Needs you'], ['running', 'Running'], ['waiting', 'Waiting'], ['done', 'Replaced'], ['left', 'Not replaced']];
  /** How a replacement stands. It is green only when every certificate is replaced and on its systems. */
  function standing({ state, counts: c }) {
    if (state === 'paused') return ['warning', 'Paused'];
    if (state === 'stopped') return ['neutral', 'Stopped'];
    if (c.needs) return STATES.needs;
    if (state === 'running') return ['info', 'Running'];
    if (c.running + c.waiting) return ['info', 'Delivering'];
    return c.left ? ['neutral', 'Finished'] : ['success', 'All replaced'];
  }
  /** How far it is, in the same words everywhere. */
  const tally = (c) => [`${c.done} of ${c.total} replaced`, c.needs > 0 && `${c.needs} need${c.needs === 1 ? 's' : ''} you`, c.left > 0 && `${c.left} not replaced`,
    c.running + c.waiting > 0 && `${c.running + c.waiting} still open`].filter(Boolean).join(', ');

  const stateOf = (item) => item.needs ? 'needs' : item.state === 'delivering' && item.opensAt ? 'window' : item.state;

  function detail(item, r) {
    const reason = item.reason && html`<span class="break">${item.reason}</span>`;
    const open = (label) => html`<small><a href="${certificateHref(item)}" aria-label="Open ${item.name}">${label}</a></small>`;
    if (['certificate', 'delivery'].includes(item.needs)) return html`${reason}${open('Open the certificate')}`;
    if (item.needs) return reason;
    if (item.state === 'delivering') return html`${item.verifiedBindings} of ${count(item.bindings, 'place')} verified.${item.opensAt && html` Next window: ${V.ui.when(item.opensAt)}`}`;
    if (item.state === 'waiting' && item.opensAt) return html`<span>${reason} The CA accepts no new orders before ${V.ui.when(item.opensAt)}. ${r.state === 'running' && 'It goes on by itself then.'}</span>`;
    if (item.state === 'done') return reason || (item.bindings ? 'Verified on every place.' : 'Issued. It is on no system.');
    return reason;
  }
  // What is recorded about a certificate that was replaced, what needs a look first.
  const OLD = {
    refused: ['error', 'Not revoked'], unknown: ['warning', 'Outcome unknown'], unpublished: ['warning', 'Not published yet'], valid: ['neutral', 'Valid'],
    revoked: ['success', 'Revoked'], ended: ['neutral', 'Ended'], deleted: ['neutral', 'Deleted'],
  };
  const OLD_ORDER = Object.keys(OLD);
  const oldState = ({ old }) => !old ? '' : old.unpublishedCaId ? 'unpublished' : ['rejected', 'not_sent'].includes(old.state) ? 'refused' : old.state;
  const oldSays = {
    refused: 'The list says why.', unknown: 'A request may have reached the CA.', unpublished: 'Revoked, but not in the published revocation list of the CA.',
  };

  function oldCertificates(r) {
    const n = (state) => r.items.filter((i) => oldState(i) === state).length;
    return r.items.some((i) => i.old) && panel('Old certificates', html`
      ${facts(OLD_ORDER.filter((state) => n(state) > 0).map((state) => [OLD[state][1], String(n(state)), oldSays[state]]))}
      <p>The replacement revokes nothing. An old certificate stays valid until it ends or is revoked, and VERNIMP cannot see every system that uses it.</p>`);
  }

  /** The state of the old certificate. Revoking it stays with its version, on the page of the certificate. */
  function oldCell(item) {
    const { old } = item, state = oldState(item);
    if (!old) return '';
    const { acmeOutcomes } = V.certificateParts;
    const to = (href, label, name) => html`<small><a href="${href}" aria-label="${name}">${label}</a></small>`;
    return html`${chip(...OLD[state])}
      ${['refused', 'unknown'].includes(state) && html`<small class="break">${acmeOutcomes[old.state]}</small>`}
      ${old.notAfter && state !== 'revoked' && html`<small>${state === 'ended' ? 'On' : 'Ends'} ${date(old.notAfter)}</small>`}
      ${state === 'unpublished' && to(V.issuingCA.href(old.unpublishedCaId), 'Open the CA', `Open the CA of the old certificate of ${item.name}`)}
      ${state === 'valid' && allowed() && (old.revocable ? to(`${certificateHref(item)}?version=${encodeURIComponent(old.versionId)}`, 'Revoke…', `Revoke the old certificate of ${item.name}`)
        : html`<small class="break">VERNIMP cannot revoke it. Revoke it at its CA.</small>`)}`;
  }

  function progress(r) {
    const n = (...states) => r.items.filter((i) => states.includes(stateOf(i))).length;
    const { counts } = r, open = isOpen(r), settled = counts.done + counts.left;
    const needs = (what) => r.items.filter((i) => i.needs === what).length;
    const approvals = needs('approval'), refused = needs('source');
    const act = allowed(), replaced = r.items.some((i) => i.old);
    const actions = act && (open ? html`${button('Stop…', { action: 'ca-reissue-stop' })}
        ${r.state === 'running' ? button('Pause', { action: 'ca-reissue-state', data: { state: 'paused' } }) : button('Resume', { action: 'ca-reissue-state', data: { state: 'running' }, tone: approvals ? '' : 'primary' })}
        ${r.state === 'running' && refused > 0 && button('Try again', { action: 'ca-reissue-state', data: { state: 'running', again: 'yes' }, tone: approvals ? '' : 'primary' })}
        ${approvals > 0 && button(approvals === 1 ? 'Approve the remaining certificate…' : `Approve the remaining ${approvals}…`, { action: 'ca-reissue-approve', tone: 'primary' })}` : '');
    const said = r.state === 'running' ? counts.needs ? counts.running + counts.waiting ? 'The others go on.' : '' : `${r.atOnce} orders at a time for each CA profile, the soonest risk first`
      : r.state === 'paused' ? 'No new orders. Orders already placed go on.' : counts.running + counts.waiting ? 'No more orders. Those already placed go on.' : '';
    return html`${panel(open ? 'Progress' : 'Result', html`
      ${r.note && html`<p class="notice" role="status">${r.note}</p>`}
      ${facts([
        ['State', chip(...standing(r)), said],
        ['Certificates', tally(counts)],
        ['New certificates from', r.targetName || 'The CA of each certificate', `Key type: ${keyName(r.keyPolicy)}`],
        ['Started', V.ui.when(r.startedAt)],
      ])}
      <progress class="reissue-progress" max="${counts.total}" value="${settled}" aria-label="${settled} of ${count(counts.total)} finished"></progress>
      ${n('failed', 'attention') > 0 && html`<p>Open the order of a failed certificate to see the cause and to retry it. A retry continues the same order.</p>`}`, { actions })}
      ${oldCertificates(r)}
      ${panel('Certificates', V.tables.list('ca-reissue', r.items, {
        caption: 'Certificates to replace', noun: 'certificates', placeholder: 'Name or CA', sort: 'state', quiet: true,
        search: (i) => [i.name, i.caName, i.reason], ids: (i) => [i.certificateId, i.jobId],
        filters: [{ id: 'state', label: 'Show', all: 'All', match: (i, group) => i.group === group, options: GROUPS, scope: true },
          ...(replaced ? [{ id: 'old', label: 'Filter by old certificate', all: 'All old certificates', value: oldState, options: OLD_ORDER.map((state) => [state, OLD[state][1]]) }] : []), V.tables.environmentFilter],
        columns: [
          { id: 'name', label: 'Certificate', locked: true, value: (i) => i.name, cell: link },
          { id: 'ca', label: 'CA', optional: true, value: (i) => i.caName, cell: (i) => html`<span class="break">${i.caName}</span>` },
          { id: 'state', label: 'State', fit: true, type: 'number', words: ['problems first', 'problems last'], value: (i) => ORDER.indexOf(stateOf(i)), cell: (i) => chip(...STATES[stateOf(i)]) },
          { id: 'detail', label: 'Details', cell: (i) => detail(i, r) },
          ...(replaced ? [{ id: 'old', label: 'Old certificate', type: 'number', words: ['problems first', 'problems last'], value: (i) => i.old ? OLD_ORDER.indexOf(oldState(i)) : OLD_ORDER.length, cell: oldCell }] : []),
          { id: 'job', label: 'Order', fit: true, cell: (i) => i.jobId && html`<a href="#jobs/${encodeURIComponent(i.jobId)}" aria-label="Order of ${i.name}">Open</a>` },
        ],
      }))}`;
  }

  /** The systems of a certificate and when each takes the new one. */
  function targets(item, r) {
    if (!item.targets.length) return html`<span class="muted">None</span>`;
    return html`${item.targets.map((t) => {
      const system = r.systems[t.consumerId] || {}, opensAt = system.certificateOpensAt?.[item.certificateId];
      return html`<span class="break reissue-target">${t.consumerName}${!item.blocker && system.paused ? html`<small>Paused: waits until it is resumed</small>`
        : !item.blocker && system.certificatesBlocked?.includes(item.certificateId) ? html`<small><a href="#consumers/${encodeURIComponent(t.consumerId)}">Correct the maintenance window</a></small>`
        : !item.blocker && opensAt && html`<small>From ${V.ui.when(opensAt)}</small>`}</span>`;
    })}`;
  }

  /**
   * How long the published limits hold up these certificates at least, the longest first: { items, seconds, what }. A CA counts
   * names for its whole directory and new orders for an account, whichever CA profile they come from.
   */
  function limited(r, items) {
    const limits = (i) => r.limits[i.targetCaProfileId], setOf = (i) => [...new Set(i.names.map((name) => name.toLowerCase()))].sort().join(' ');
    const counted = items.filter((i) => i.limit.counts === 'yes').map((i) => ({ i, key: `${limits(i).directory} ${setOf(i)}` }));
    // Exactly the same names count together. Only the first order for them is new to the CA, and only if it never issued them before.
    const fresh = [...new Map(counted.filter(({ i }) => !i.limit.again).map((e) => [e.key, e.i])).values()];
    const late = (limit, entries, what) => [...Map.groupBy(entries, (e) => e.key).values()].map((same) => {
      const { atOnce, seconds } = limits(same[0].i)[limit];
      return { items: same.map((e) => e.i), seconds: Math.max(0, same.length - atOnce) * seconds, what: what(same.length, same[0]) };
    });
    return [
      ...late('exact', counted, (n) => `new certificates for exactly the same names, and ${n} have them`),
      ...late('domain', fresh.flatMap((i) => i.limit.domains.map((domain) => ({ i, domain, key: `${limits(i).directory} ${domain}` }))), (n, { domain }) => `new certificates for ${domain}, and ${n} are for it`),
      ...late('orders', fresh.map((i) => ({ i, key: limits(i).account })), () => 'new orders'),
    ].sort((a, b) => b.seconds - a.seconds);
  }
  /** The waiting time at the CAs. A number only where a published limit gives one, and "no wait" only where VERNIMP signs itself. */
  function limitWords(r, items) {
    const [slow] = limited(r, items);
    const name = (i) => r.names[i.targetCaProfileId] || 'the CA';
    if (slow?.seconds) {
      const of = [...new Set(slow.items.map(name))];
      const who = of.length > 1 ? `${of.slice(0, -1).join(', ')} and ${of.at(-1)} share` : `${of[0]} publishes`;
      return [`At least ${V.ui.span(slow.seconds * 1000)}`, `${who} a limit for ${slow.what}. The rest waits and goes on by itself.`];
    }
    const unknown = items.find((i) => i.limit.counts === 'unknown'), counted = items.find((i) => i.limit.counts === 'yes');
    if (unknown) return ['Can take longer', `VERNIMP does not know the limits of ${name(unknown)}. Orders it slows down wait and go on by themselves.`];
    if (counted) return ['Can take longer', `Earlier orders count against the limits of ${name(counted)} too. Orders it slows down wait and go on by themselves.`];
    const renewed = items.find((i) => r.limits[i.targetCaProfileId]);
    return renewed ? ['Probably no wait', `Each order can name the certificate it replaces. ${name(renewed)} does not count such orders against its limits. Whether it accepts the name shows when the order is placed.`]
      : ['No wait expected', 'VERNIMP signs them itself.'];
  }
  function systemWords(r, items) {
    const ids = [...new Set(items.flatMap((i) => i.targets.map((t) => t.consumerId)))];
    // A system counts with the last of the chosen certificates it takes. Others on it do not matter.
    const last = (id) => items.filter((i) => i.targets.some((t) => t.consumerId === id)).map((i) => r.systems[id]?.certificateOpensAt?.[i.certificateId]).filter(Boolean).sort().at(-1);
    const paused = ids.filter((id) => r.systems[id]?.paused).length;
    // One of the chosen certificates never gets there until a person corrects its window.
    const blocked = new Set(ids.filter((id) => !r.systems[id]?.paused && items.some((i) => r.systems[id]?.certificatesBlocked?.includes(i.certificateId))));
    const later = ids.filter((id) => !r.systems[id]?.paused && !blocked.has(id)).map(last).filter(Boolean).sort();
    const atOnce = ids.length - later.length - paused - blocked.size;
    const parts = [atOnce > 0 && `${atOnce} at once`, blocked.size > 0 && `${blocked.size} only after the maintenance window is corrected`, later.length > 0 && html`${later.length} in their maintenance window, the last on ${date(later.at(-1))}`,
      paused > 0 && `${paused} paused`].filter(Boolean);
    return [String(ids.length), html`${parts.map((part, i) => html`${i > 0 && ', '}${part}`)}`];
  }
  /** What the start means for the chosen certificates. It is drawn again with every change of the selection. */
  function summary(r) {
    const items = chosenOf(r), production = items.filter((i) => i.production).length;
    if (!items.length) return html`<p>Choose the certificates to replace.</p>`;
    return facts([
      ['Certificates', String(items.length), 'The soonest risk first'],
      ['Systems', ...systemWords(r, items)],
      ['Waiting time at the CA', ...limitWords(r, items)],
      ['Your approval', production ? count(production) : 'Not needed', production > 1 ? 'One decision for all of them' : ''],
    ]);
  }
  // What was chosen but cannot be replaced by this CA stays chosen for another one.
  const chosenOf = (r) => r.items.filter((i) => !i.blocker && r.chosen.has(i.certificateId));
  const REVOCATION = { revoked: ['error', 'Revoked'], unknown: ['warning', 'Revocation not confirmed'], refused: ['warning', 'Not revoked by the CA'] };

  function choose(ca, r) {
    const free = r.items.filter((i) => !i.blocker).length, blocked = r.items.length - free;
    const all = r.only && html`<p>${r.items.length ? 'These are the certificates the list showed.' : 'The certificates the list showed are no longer in use.'} <button type="button" class="link-button" id="reissue-every">Choose from all certificates</button></p>`;
    if (!r.items.length) return panel('Certificates', all || html`<p>${ca ? 'This CA has no certificate in use.' : 'There is no certificate to replace.'}</p>`);
    const actions = free > 0 && html`<span id="reissue-count" role="status"></span>
      <button type="button" id="reissue-all">Select all</button><button type="button" id="reissue-none">Clear selection</button>
      <button type="button" class="primary" id="reissue-start" aria-describedby="reissue-count">Review and start…</button>`;
    return panel('Certificates', html`
      ${all}
      ${blocked > 0 && html`<p>${count(blocked)} cannot be replaced here. The list says why.</p>`}
      <div id="reissue-summary" class="reissue-summary">${free > 0 && summary(r)}</div>
      ${V.tables.list('ca-reissue-choice', r.items, {
        caption: 'Certificates to choose from', noun: 'certificates', placeholder: 'Name, system or CA', quiet: true,
        search: (i) => [i.name, i.names, i.caName, i.blocker, i.targets.map((t) => t.consumerName)], ids: (i) => [i.certificateId],
        filters: [{ id: 'ca', label: 'Filter by CA', all: 'All CAs', value: (i) => i.caName }, V.tables.environmentFilter,
          { id: 'possible', label: 'Filter by result', all: 'All results', value: (i) => i.blocker ? 'no' : 'yes', options: [['yes', 'Can be replaced'], ['no', 'Cannot be replaced']] }],
        columns: [
          { id: 'name', label: 'Certificate', locked: true, value: (i) => i.name, cell: (i) => {
            const others = i.names.filter((name) => name !== i.name);
            const names = html` ${V.parts.tag(i.environment)}${!r.keyPolicy && i.keyPolicy && html`<small>${keyName(i.keyPolicy)}</small>`}${others.length > 0 && html`<small class="break">${others.slice(0, 3).join(', ')}${others.length > 3 && ` and ${others.length - 3} more`}</small>`}`;
            return i.blocker ? html`<span class="break">${i.name}</span>${names}`
              : html`<label class="check reissue-pick"><input type="checkbox" data-reissue value="${i.certificateId}" autocomplete="off" ${r.chosen.has(i.certificateId) && html`checked`}><span class="break">${i.name}${names}</span></label>`;
          } },
          ...(ca ? [] : [{ id: 'ca', label: 'CA now', value: (i) => i.caName, cell: (i) => html`<span class="break">${i.caName}</span>` }]),
          { id: 'targets', label: 'Systems', cell: (i) => targets(i, r) },
          { id: 'expires', label: 'Until', fit: true, type: 'date', value: (i) => i.notAfter, cell: (i) => {
            const until = i.notAfter ? date(i.notAfter) : '—';
            return i.revocation ? html`${chip(...REVOCATION[i.revocation])}${i.revocation !== 'revoked' && html`<small>${until}</small>`}` : until;
          } },
          { id: 'result', label: 'What happens', value: (i) => i.blocker ? 1 : 0, type: 'number', words: ['possible first', 'not possible first'], cell: (i) => i.blocker
            ? html`${chip('warning', 'Not possible')}<small class="break">${i.blocker}</small>`
            : html`${i.production ? 'Needs your approval' : 'Needs no approval'}${i.notes.map((note) => html`<small class="break">${note}</small>`)}${i.renewalApproval && html`<small class="break">${i.renewalApproval} <a href="${certificateHref(i)}" aria-label="Approve unattended renewal for ${i.name} again">Approve again</a></small>`}` },
        ],
      })}`, { count: r.items.length, actions });
  }

  const source = (r) => r.target ? r.targetName : 'The CA of each certificate';
  function startBody(r, items) {
    const production = items.filter((i) => i.production), others = items.filter((i) => !i.production);
    return html`${facts([
        ['New certificates from', source(r), `Key type: ${keyName(r.keyPolicy)}`],
        ['Systems', ...systemWords(r, items)],
        ['Waiting time at the CA', ...limitWords(r, items)],
      ])}
      <p>VERNIMP orders three at a time for each CA profile and delivers like any renewal. Each system keeps its current certificate until it takes the new one. VERNIMP checks the new one live where it can. The replacement revokes nothing.</p>
      ${production.length > 0 && html`<p>With your confirmation you approve the order and the delivery of ${production.length === 1 ? 'this production certificate' : `these ${production.length} production certificates`}. Each approval holds until its order is placed or you stop the replacement.</p>
        ${names(production, 'Production certificates')}`}
      ${others.length > 0 && html`${production.length > 0 && html`<p>${others.length === 1 ? 'This one needs' : `These ${others.length} need`} no approval:</p>`}${names(others, production.length ? 'Certificates without an approval' : 'Certificates to replace')}`}`;
  }

  /** The certificates of a decision and where each of them is delivered. */
  const names = (items, label) => html`<ul aria-label="${label}">${items.map((i) => html`<li class="break">${i.name}${i.targets.length > 0
    && html` <small>on ${i.targets.map((t) => t.consumerName + (t.bindingIds.length > 1 ? ` (${t.bindingIds.length} places)` : '')).join(', ')}</small>`}</li>`)}</ul>`;

  /** Gives the approvals of the open replacement that ended again. The server says which ones and where they are delivered. */
  async function approve(r) {
    const calls = callsOf(r.caProfileId);
    const { items } = await api.call(calls.review, { params: calls.params, body: { reissueId: r.id } });
    const ready = items.filter((i) => !i.blocker);
    if (!ready.length) {
      toast('These certificates changed in the meantime.');
      return V.app.reload();
    }
    const change = { reissueId: r.id, certificates: ready.map((i) => ({ certificateId: i.certificateId, review: i.review })) };
    return V.confirm.dialog({
      heading: ready.length === 1 ? 'Approve the remaining certificate?' : `Approve the remaining ${count(ready.length)}?`, confirm: 'Approve', change, action: 'ca_reissue.start', route: calls.reauth, params: calls.params,
      body: html`<p>Their approvals ended before they were ordered. With your confirmation you approve the order from ${r.targetName || 'the CA of each certificate'} and the delivery of ${ready.length === 1 ? 'this production certificate' : 'these production certificates'}. Each approval holds until its order is placed or the replacement is stopped.</p>
        ${names(ready, 'Production certificates')}`, mainLast: true,
      send: (proof) => api.call(calls.start, { params: calls.params, body: { ...change, ...proof } }),
      done: ({ reissue }) => { toast(reissue.state === 'paused' ? 'Approved. Resume the replacement to continue.' : 'Approved. The replacement goes on.', { tone: 'success' }); return V.app.reload(); },
    });
  }

  async function start(ca, r, changed) {
    const items = chosenOf(r), calls = callsOf(ca?.id);
    if (!allowed() || !items.length) return;
    const change = { targetCaProfileId: r.target, keyPolicy: r.keyPolicy, certificates: items.map((i) => ({ certificateId: i.certificateId, review: i.review })) };
    const heading = `Replace ${count(items.length)}?`;
    const body = startBody(r, items);
    const send = async (proof) => {
      try {
        return await api.call(calls.start, { params: calls.params, body: { ...change, ...proof } });
      } catch (error) {
        if (error.status === 409) changed(); // behind the dialog, which says what changed
        throw error;
      }
    };
    const done = ({ reissue }) => {
      review = picked = null;
      toast('Replacement started.', { tone: 'success' });
      location.hash = progressHref(reissue.id);
    };
    if (items.some((i) => i.production))
      return V.confirm.dialog({ heading, confirm: 'Approve and start', change, action: 'ca_reissue.start', route: calls.reauth, params: calls.params, body, send, done, mainLast: true });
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
        const result = await send();
        closeModal();
        await done(result);
      } catch (error) {
        go.disabled = false;
        put($('#reissue-error', root), V.forms.explain(error));
      }
    };
  }

  /** Asks the server what a replacement would mean. A selection from the certificate list starts chosen, all certificates of all CAs do not.
   *  When the server refuses the CA, the answer is its reason, and the choice of the CA stays. */
  async function ask(ca, caProfiles, { target = '', keyPolicy = '', only = ca ? null : pickedNow(), chosen } = {}) {
    const calls = callsOf(ca?.id);
    const asked = { ca: ca?.id || '', person: person(), target, targetName: caProfiles.find((p) => p.id === target)?.name || '', keyPolicy, only, chosen,
      names: Object.fromEntries(caProfiles.map((p) => [p.id, p.name])), items: [], systems: {}, limits: {}, refusal: '' };
    try {
      const { items, systems = {}, limits = {} } = await api.call(calls.review, { params: calls.params, body: { targetCaProfileId: target, keyPolicy, ...(only && { certificateIds: only }) } });
      const mine = only ? items.filter((i) => only.includes(i.certificateId)) : items;
      return { ...asked, items: mine, systems, limits, chosen: chosen || new Set(ca || only ? mine.map((i) => i.certificateId) : []) };
    } catch (error) {
      if (error.status !== 400 && error.status !== 409) throw error;
      return { ...asked, refusal: V.forms.explain(error, { write: false }) };
    }
  }

  V.caReissue = {
    href, progressHref,
    /** The link on the pages of a CA. Certificates signed by hand are not ordered by VERNIMP. */
    button: (ca) => allowed() && ca.source !== 'manual' && linkButton('Replace certificates…', href(ca.id)),
    /** Opens the page for the certificates that a list shows. Without a search or a filter it offers all of them. */
    choose(ids) {
      review = null;
      picked = ids && { person: person(), ids };
      location.hash = CHOOSE;
    },
    /** One line for each open replacement, above the certificate list. */
    line: (reissues = []) => reissues.filter(isOpen).map((r) => html`<p class="notice">${r.state === 'paused' ? 'Paused. ' : ''}${r.caName ? `Certificates of ${r.caName}: ` : ''}${tally(r.counts)}.
      <a href="${progressHref(r.id)}">Open the replacement</a></p>`),
  };

  /** One of the two choices that the list follows. */
  const pick = (name, label, value, options, hint) => html`<div class="field"><label for="reissue-${name}">${label}</label>
    <select id="reissue-${name}" autocomplete="off" aria-describedby="reissue-${name}-hint">${options.map(([id, text]) => html`<option value="${id}"${id === value && html` selected`}>${text}</option>`)}</select>
    <p class="hint" id="reissue-${name}-hint">${hint}</p></div>`;
  function replacementHint(profiles, id, key) {
    const hint = profiles.find((p) => p.id === id)?.keyHint;
    const explain = key ? 'VERNIMP creates a new key of this type for every certificate.'
      : 'Each certificate gets a new key of its current type. The list shows each type.';
    return hint && !hint.keyPolicies.includes(key) ? explain + ' ' + V.ui.templateKeyHint(hint) : explain;
  }
  /** What issues the new certificates, and the list that belongs to it, for the certificates of one CA or for a selection. */
  function choice(ca, caProfiles) {
    const r = reviewed(ca);
    if (!r) return '';
    const usable = caProfiles.filter((p) => p.source !== 'manual' && p.id !== ca?.id);
    return html`${panel('New certificates', html`<div class="form">
        ${pick('target', 'Issued by', r.target, [[ca?.id || '', ca ? `${ca.name} (same CA)` : 'The CA each certificate has now'], ...usable.map((p) => [p.id, `${p.name} (${V.ui.ENVIRONMENTS[p.environment]})`])],
          'With another CA, each certificate changes its CA together with its order. Later renewals use the new CA.')}
        ${pick('key', 'Key type', r.keyPolicy, [['', 'Keep the key type of each certificate'], ...V.ui.keyChoices().map((o) => [o.value, o.label])], replacementHint(caProfiles, r.target, r.keyPolicy))}
      </div><p class="form-error" id="reissue-refusal" role="alert">${refusal(r)}</p><p class="muted" id="reissue-status" role="status"></p>`)}
      <div id="reissue-list">${r.refusal ? '' : choose(ca, r)}</div>`;
  }
  const refusal = (r) => r.refusal && html`${r.refusal}${r.retry && html` <button type="button" id="reissue-retry">Try again</button>`}`;

  // Only the newest question may answer.
  let asking = 0;
  function bindChoice(root, ca, caProfiles) {
    if (!reviewed(ca)) return;
    const target = $('#reissue-target', root), key = $('#reissue-key', root), list = $('#reissue-list', root), status = $('#reissue-status', root);
    /** Draws the list for what the two choices say now. The certificates that were chosen stay chosen. */
    async function follow(change = {}) {
      const mine = ++asking, page = V.current.token, before = review;
      const next = { target: target.value, keyPolicy: key.value, only: before.only, chosen: before.chosen, ...change };
      status.textContent = 'Updating the list…';
      list.inert = true; // nothing starts from a list that belongs to another CA or key type
      let answer;
      try {
        answer = await ask(ca, caProfiles, next);
      } catch (error) {
        answer = { ...before, ...next, items: [], refusal: V.forms.explain(error, { write: false }), retry: true };
      }
      if (mine !== asking || page !== V.current.token) return;
      review = answer;
      if (!answer.only) picked = null;
      put($('#reissue-refusal', root), refusal(answer));
      put(list, answer.refusal ? '' : choose(ca, answer));
      list.inert = false;
      status.textContent = answer.refusal ? '' : `${count(answer.items.filter((i) => !i.blocker).length)} can be replaced.`;
      V.tables.bind(list);
      bindList();
      if (answer.retry) $('#reissue-retry', root).onclick = () => { target.focus(); return follow(); };
    }
    function bindList() {
      const r = review;
      if (r.refusal) return;
      const every = $('#reissue-every', root);
      if (every) every.onclick = () => { target.focus(); return follow({ only: null }); };
      if (!$('#reissue-start', root)) return;
      // A search or a sort draws the rows again. The selection is kept here.
      const update = () => {
        const n = chosenOf(r).length;
        for (const box of root.querySelectorAll('[data-reissue]')) box.checked = r.chosen.has(box.value);
        $('#reissue-count', root).textContent = `${n} selected`;
        $('#reissue-start', root).disabled = !n;
        put($('#reissue-summary', root), summary(r));
      };
      $('#ca-reissue-choice-rows', root).addEventListener('change', ({ target: box }) => {
        if (!box.matches('[data-reissue]')) return;
        r.chosen[box.checked ? 'add' : 'delete'](box.value);
        update();
      });
      $('#reissue-all', root).onclick = () => { for (const i of V.tables.matching('ca-reissue-choice')) if (!i.blocker) r.chosen.add(i.certificateId); update(); };
      $('#reissue-none', root).onclick = () => { r.chosen.clear(); update(); };
      $('#reissue-start', root).onclick = () => start(ca, r, follow);
      update();
    }
    target.onchange = key.onchange = () => {
      $('#reissue-key-hint', root).textContent = replacementHint(caProfiles, target.value, key.value);
      return follow();
    };
    bindList();
  }
  /** The choices as they were left. What they mean is asked again: a refusal can be over by now, or an approval given. */
  async function prepare(ca, caProfiles) {
    review = await ask(ca, caProfiles, reviewed(ca) || { target: ca?.id || '' });
  }
  const busy = (reissue) => reissue?.state === 'running' || !!reissue?.items.some((i) => ['ordering', 'delivering'].includes(i.state));

  // The certificates of one CA.
  V.views['settings-ca-reissue'] = {
    section: 'settings', parent: ['settings/ca', 'Certificate authorities'], title: ({ ca }) => `Replace certificates of ${ca.name}`,
    async load({ id }) {
      const [{ caProfiles }, { reissue }] = await Promise.all([api.call('caProfiles'), api.call('caReissue', { params: { id } })]);
      const ca = caProfiles.find((p) => p.id === id);
      if (!ca) throw new api.ApiError('This CA could not be found.', { status: 404 });
      if (!isOpen(reissue)) await prepare(ca, caProfiles);
      return { ca, caProfiles, reissue };
    },
    busy: ({ reissue }) => busy(reissue),
    holdRefresh: () => !isOpen(V.current.data.reissue) && !!reviewed(V.current.data.ca),
    render: ({ ca, caProfiles, reissue }) => html`${title(`Replace certificates of ${ca.name}`, 'For example when this CA loses trust, its chain changes or keys leaked.')}
      ${isOpen(reissue) ? progress(reissue) : html`${choice(ca, caProfiles)}${reissue && html`<p>The last replacement started ${V.ui.when(reissue.startedAt)}. <a href="${progressHref(reissue.id)}">Open the last replacement</a></p>`}`}`,
    bind(root, { ca, caProfiles, reissue }) { if (!isOpen(reissue)) bindChoice(root, ca, caProfiles); },
  };

  // A selection from any CA.
  V.views['certificates-replace'] = {
    section: 'certificates', parent: ['certificates', 'Certificates'], title: 'Replace certificates',
    async load() {
      const [{ caProfiles }, { reissues }] = await Promise.all([api.call('caProfiles'), api.call('caReissues')]);
      await prepare(null, caProfiles);
      return { caProfiles, reissues };
    },
    holdRefresh: () => !!reviewed(),
    render: ({ caProfiles, reissues }) => html`${title('Replace certificates', 'For example when a CA loses trust or keys leaked. New keys for all of them, from the same CA or another one.')}
      ${V.caReissue.line(reissues)}
      ${choice(null, caProfiles)}
      ${reissues.some((r) => !isOpen(r)) && panel('Earlier replacements', V.tables.list('ca-reissue-earlier', reissues.filter((r) => !isOpen(r)), {
        caption: 'Earlier replacements', noun: 'replacements', placeholder: 'CA', quiet: true, sort: '-started', prefix: 'earlier',
        search: (r) => [r.caName, r.targetName],
        columns: [
          { id: 'started', label: 'Started', locked: true, type: 'date', value: (r) => r.startedAt, cell: (r) => html`<a href="${progressHref(r.id)}">${V.ui.when(r.startedAt)}</a>` },
          { id: 'what', label: 'Certificates', cell: (r) => html`${tally(r.counts)}${r.caName && html`<small class="break">From ${r.caName}</small>`}` },
          { id: 'target', label: 'New certificates from', cell: (r) => html`<span class="break">${r.targetName || 'The CA of each certificate'}</span>` },
          { id: 'state', label: 'State', fit: true, cell: (r) => chip(...standing(r)) },
        ],
      }))}
      <p>To change one certificate first and go on only after you checked it, use the <a href="#certificates/incident">step-by-step checklist</a>.</p>`,
    bind(root, { caProfiles }) { bindChoice(root, null, caProfiles); },
  };

  // One replacement, whoever started it from where. Viewers see it without the buttons.
  V.views['certificates-replacement'] = {
    section: 'certificates', parent: ['certificates', 'Certificates'], title: ({ reissue: r }) => r.caName ? `Replacement of the certificates of ${r.caName}` : `Replacement of ${count(r.items.length)}`,
    load: ({ id }) => api.call('replacement', { params: { id } }),
    busy: ({ reissue }) => busy(reissue),
    render: ({ reissue: r }) => html`${title(V.views['certificates-replacement'].title({ reissue: r }), r.state === 'running' ? 'It goes on by itself. You can leave this page.' : '')}${progress(r)}`,
  };

  const setState = (state, more) => api.call('setCAReissueState', { params: { id: V.current.data.reissue.id }, body: { state, ...more } });
  const current = () => allowed() && isOpen(V.current.data.reissue);

  V.actions.register('ca-reissue-state', async (el) => {
    if (!current()) return;
    await setState(el.dataset.state, el.dataset.again && { tryAgain: true });
    toast(el.dataset.again ? 'VERNIMP orders there again.' : el.dataset.state === 'paused' ? 'Replacement paused.' : 'Replacement resumed.');
    await V.app.reload();
  });

  V.actions.register('ca-reissue-approve', () => current() ? approve(V.current.data.reissue) : undefined);

  V.actions.register('ca-reissue-stop', () => {
    const { reissue } = V.current.data;
    if (!current()) return;
    const left = reissue.items.filter((i) => i.state === 'waiting').length;
    plainDialog({
      heading: 'Stop this replacement?', confirm: 'Stop replacement', tone: 'danger',
      body: html`<p>${left === 1 ? '1 waiting certificate stays as it is.' : `${left} waiting certificates stay as they are.`} Orders already placed go on. Unused approvals of this replacement are withdrawn.</p>
        <p>A stopped replacement cannot be resumed. You can start another one for the remaining certificates.</p>`,
      send: () => setState('stopped'),
      done: () => { toast('Replacement stopped.'); return V.app.reload(); },
    });
  });
})();
