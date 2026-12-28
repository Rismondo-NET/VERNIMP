// The repair of something that stopped, from the missing input until it works again, in one dialog. The browser asks for
// the input and shows what the server says: which work belongs to the repair, what continuing it does and what became of
// it. The server starts it with one request, so the dialog can be closed at any moment.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, $, put, button, linkButton, dateTime, date, when } = V.ui;
  const { api } = V;
  const call = (name, id, body) => api.call(name, { ...(id && { params: { id } }), ...(body && { body }) });
  const pause = (ms) => new Promise((done) => setTimeout(done, ms));
  const say = (error) => V.forms.explain(error, { write: false });
  const count = (n, word) => `${n} ${n === 1 ? word : word === 'delivery' ? 'deliveries' : word + 's'}`;
  const LISTS = { dns_profile: ['dnsProfiles', 'dnsProviders', 'providers'], ca_profile: ['caProfiles'], connection_profile: ['connectionProfiles', 'adapters', 'adapters'] };

  // ---- what the server knows ------------------------------------------------------------------
  const nameOf = (x) => x.consumer ? `${x.certificate.name} to ${x.consumer.name}` : x.certificate.name;
  const words = (x) => `the ${x.kind} ${x.kind === 'order' ? 'for' : 'of'} ${nameOf(x)}`;
  const the = (text) => text[0].toUpperCase() + text.slice(1);
  /** What needs a person before it goes on, or can be started now. */
  const halted = (s) => s.items.filter((x) => x.canContinue || ['stopped', 'approval'].includes(x.state));
  const able = (s) => s.items.filter((x) => x.canContinue);
  /** The work as it is shown at this moment: what a click sends. The server refuses what has changed since. */
  const shown = (s) => able(s).map(({ jobId, review }) => ({ jobId, review }));
  /** What the dialog says about where a piece goes and when, without the attempts that VERNIMP counts. */
  const said = (x) => x?.canContinue ? JSON.stringify([x.kind, x.adapter, x.destinations, x.windowOpensAt]) : '';
  /** What this repair continued earlier and what has stopped for another reason since is history here, not its work. */
  function sort(s, items) {
    const past = (x) => s.repair && !x.affected && !s.sent.has(x.jobId) && !s.jobs.includes(x.jobId) && ['stopped', 'approval'].includes(x.state);
    s.past = items.filter(past);
    s.items = items.filter((x) => !past(x));
  }

  /** Everything that stopped for this repair and what became of what was continued. */
  async function look(s) {
    const r = s.repair;
    if (!r && !s.jobs.length) return '';
    const { at, items } = await api.call('repair', { query: [...(r ? [['type', r.type], ['id', r.id], ['kind', r.kind]] : []),
      ...s.jobs.map((id) => ['jobId', id]), ...(s.since ? [['since', s.since]] : [])] });
    sort(s, items);
    if (!s.manifests && items.some((x) => x.adapter)) s.manifests = (await call('adapters')).adapters;
    return at;
  }

  /** Reads what stopped and what it stopped at. */
  async function read(s) {
    const t = s.target;
    let cause = null, object = null, focus = null;
    Object.assign(s, { row: null, thing: null, kind: null, jobs: [], since: '' });
    if (t.incident) {
      s.row = (await call('incidents')).incidents.find((r) => r.id === t.incident) || null;
      ({ cause = null, object = null } = s.row || {});
      // One stopped job without a repair that others share is that job.
      if (s.row?.jobs.length === 1 && !V.repair.of(cause, object)) t.job = s.row.jobs[0].id;
    }
    if (t.delivery) {
      focus = await call('deployment', t.delivery);
      cause = focus.failure;
      const { connectionProfileId: id } = await call('consumer', focus.consumerId).catch(() => ({}));
      object = id && { type: 'connection_profile', id };
    } else if (t.job) {
      focus = await call('job', t.job);
      cause = focus.cause || cause;
      if (focus.subjectType === 'deployment') {
        t.delivery = focus.subjectId;
        return read(s);
      }
    }
    s.cause = cause;
    s.focus = focus;
    // Only what no longer has a cause keeps the repair it was opened with. Another cause has another repair, or none.
    s.repair = V.repair.of(cause, object) || (!cause && (s.repair || (t.type ? { type: t.type, id: t.id, kind: t.kind, name: t.name } : null))) || null;
    s.allowed = V.repair.canRepair();
    s.items = [];
    s.past = [];
    const r = s.repair;
    if (r && s.allowed) {
      const [list, catalogue, key] = LISTS[r.type];
      const [profiles, kinds] = await Promise.all([call(list), catalogue ? call(catalogue) : {}]);
      s.thing = profiles[list].find((p) => p.id === r.id);
      s.kind = kinds[key]?.find((k) => (k.id || k.type) === (s.thing?.provider || s.thing?.adapter));
      if (s.thing) r.name = s.thing.name;
    }
    if (focus) s.jobs = [focus.jobId || focus.id];
    s.since = await look(s);
    s.before = new Map(s.items.map((x) => [x.jobId, x.places]));
  }

  /** Whether the input was stored after the work stopped. */
  function stored(s) {
    if (s.repair.type === 'connection_profile') return s.thing.status === 'ok';
    const here = s.items.filter((x) => x.affected);
    return here.length ? here.every((x) => x.cause?.evidence?.credentialReplaced) : s.repair.kind === 'eab' ? s.thing.eabConfigured && !s.thing.eabRejected : s.thing.status === 'ok';
  }

  /** At the end of what can be proven: seen live, or nothing left that VERNIMP could still see. */
  const finished = (x) => x.state === 'live' || (x.state === 'done' && (x.reason === 'unused' || (x.places.length > 0 && x.places.every((p) => ['right', 'cannot'].includes(p.seen)))));
  /** An attempt that comes by itself in a moment is still part of what a person watches here. */
  const moves = (x) => x.state === 'running' || (x.state === 'waiting' && x.reason === 'next_attempt' && Date.parse(x.at) - V.ui.clock.now() < 120000);

  const placeName = (p, system = true) => [system && p.system.name, p.endpoint || p.label].filter(Boolean).join(', ');
  const some = (places) => places.slice(0, 3).map((p) => placeName(p)).join('; ') + (places.length > 3 ? ` and ${places.length - 3} more` : '');
  const linkTo = (hash, text) => html` <a href="#${hash}">${text}</a>`;
  /** Why one order or delivery is not finished, as the server gives it. */
  function why(s, x) {
    const cause = () => V.causes.sentence(x.cause, x.error);
    const to = x.system || x.consumer?.name || 'the system';
    const part = x.kind === 'order' && x.system ? `The new version is issued. Its delivery to ${to}` : 'The delivery';
    const certificate = linkTo('certificates/' + x.certificate.id, 'Open the certificate');
    const work = x.deliveryId ? linkTo('deployments/' + x.deliveryId, 'Open the delivery') : linkTo('jobs/' + x.jobId, 'Open the order');
    switch (x.state + ' ' + (x.reason || '')) {
      case 'approval new_delivery': return html`${part} needs an approval.${certificate}`;
      case 'approval delivery': return html`${part} needs an approval of its own.${work}`;
      case 'waiting next_attempt': return `${cause()} Next attempt: ${dateTime(x.at)}.`;
      case 'waiting window': return `${part} starts by itself ${dateTime(x.at)}. Nothing new is delivered to ${to} before that.`;
      case 'waiting paused': return `Deliveries to ${to} are paused.`;
      case 'waiting held': return html`${cause()} VERNIMP asks again ${dateTime(x.at)}.${work}`;
      case 'waiting first_delivery': return html`A new place on ${to} waits for its first delivery.${certificate}`;
      case 'waiting not_started': return html`${part} has not started.${certificate}`;
      case 'done unused': return 'The new version is issued. No system uses it yet.';
      case 'stopped paused': return `Deliveries to ${to} are paused.`;
      case 'stopped window_invalid': return `The maintenance window of ${to} has to be corrected first.`;
      case 'stopped destination_removed': return html`A destination was removed.${work}`;
      case 'stopped rolled_back': return html`${cause()} The previous certificate is back in place.${work}`;
      case 'stopped other_way': return html`${cause()}${certificate}`;
      case 'stopped not_delivered': return html`The delivery to ${to} was closed, so the new version does not get there by itself. Deliver it again from the certificate.${certificate}`;
      case 'stopped delivery': return html`${part} stopped. ${cause()}${work}`;
      case 'stopped refused': return html`${x.error}${work}`;
      case 'ended closed': return x.error || 'It was closed.';
      case 'ended replaced': return 'A newer version replaced it, so this one is not continued.';
      case 'ended gone': return 'The certificate no longer exists.';
      default:
    }
    if (x.state === 'approval') return `This ${x.kind} needs an approval of its own.`;
    if (x.state === 'stopped') return html`${cause()}${work}`;
    if (x.state !== 'done') return '';
    const seen = x.places.filter((p) => p.seen === 'right'), blind = x.places.filter((p) => p.seen === 'cannot'), open = x.places.filter((p) => !['right', 'cannot'].includes(p.seen));
    const next = open.filter((p) => p.nextCheckAt).sort((a, b) => Date.parse(a.nextCheckAt) - Date.parse(b.nextCheckAt)), never = open.filter((p) => !p.nextCheckAt);
    return html`${[`${x.kind === 'order' ? 'The new version is issued and' : 'The certificate is'} delivered.`, seen.length > 0 && open.length + blind.length > 0 && `Seen live: ${some(seen)}.`,
      open.length > 0 && `Not seen live yet: ${some(open)}.`, open.length === 1 && open[0].error,
      next.length > 0 && `Next live check: ${Date.parse(next[0].nextCheckAt) - V.ui.clock.now() < 60000 ? 'in the next minutes' : dateTime(next[0].nextCheckAt)}.`,
      never.length > 0 && `VERNIMP does not check ${never.length === open.length ? (open.length === 1 ? 'it' : 'them') : some(never)} again by itself. See the certificate for where it is used and to check it live.`,
      blind.length > 0 && `VERNIMP cannot check live: ${some(blind)}. Look at the service itself.`].filter(Boolean).join(' ')}${never.length > 0 && certificate}`;
  }
  const text = (s, x) => s.refusals.has(x.jobId) && !['running', 'live'].includes(x.state) ? html`It was not started: ${s.refusals.get(x.jobId)}. ${why(s, x)}` : why(s, x);

  // ---- the dialog -------------------------------------------------------------------------------
  const alive = (s) => !!s.root?.isConnected && V.ui.activeEditor()?.root === s.root;
  function frame(s) {
    s.root = V.ui.openEditor(title(s), { owner: null, invoker: s.invoker, description: s.where || ' ',
      onClose: (destination) => { if (s.touched) V.app.reload(); if (destination) location.hash = destination; } });
    s.root.classList.add('repair-dialog');
    s.host = $('#form-host', s.root);
    s.drawn = '';
    s.fresh = true;
    const status = document.createElement('p');
    status.className = 'visually-hidden';
    status.setAttribute('role', 'status');
    s.root.append(status);
    s.status = status;
  }

  /** The field and what is said beside it use the word of the system. Everything else says credential. */
  const secret = (s) => s.repair.type === 'connection_profile' && !s.kind?.connection ? 'API token' : 'credential';
  /** The CA asks for an EAB credential and none is stored. */
  const first = (s) => s.repair.kind === 'eab' && !s.thing?.eabConfigured;
  function title(s) {
    const r = s.repair, n = s.items?.length;
    if (s.phase === 'end') return endTitle(s);
    if (s.phase === 'reading') return s.target.name ? `Repair ${s.target.name}` : 'Repair';
    if (s.phase === 'unknown') return `No answer about ${r ? r.name : words(s.items[0])}`;
    if (s.phase === 'note' || !r) return s.row?.title || (s.items[0] ? `${the(words(s.items[0]))} stopped` : 'What stopped');
    if (s.phase === 'work' && s.watching) return n > 1 ? `${count(n, s.items[0].kind)} are running` : `${the(words(s.items[0]))} is running`;
    if (s.phase === 'work') return n ? `Continue ${n > 1 ? count(n, s.items[0].kind) : words(s.items[0])}` : `Check ${r.name}`;
    if (r.kind === 'silent' && !s.entering) return `Check whether ${r.name} answers`;
    if (s.phase === 'ready') return n > 1 ? `Continue ${count(n, s.items[0].kind)}` : `Continue ${n ? words(s.items[0]) : `with ${r.name}`}`;
    return first(s) ? `Enter the EAB credential of ${r.name}` : `Replace the credential of ${r.name}`;
  }

  /** The steps with their true state. */
  function steps(s) {
    const r = s.repair, out = [], n = s.items.length;
    const orders = s.items[0]?.kind === 'order';
    if (r && (s.entering || s.saved)) out.push(['Save the new credential', s.saved ? 'done' : 'todo']);
    // It opened while an attempt runs: whether the provider answers is not known before that attempt ends.
    if (r && !s.watching) out.push([orders || r.type !== 'connection_profile' ? `Check ${r.name}` : r.kind === 'silent' ? `Reach ${r.name}` : `Sign in to ${r.name}`, s.check || 'todo',
      orders && n > 1 && 'with one order first']);
    if (n) {
      const started = s.items.filter((x) => s.sent.has(x.jobId) || ['running', 'live', 'done'].includes(x.state)).length;
      const done = s.items.filter(finished).length;
      const noun = s.items[0].kind;
      const ready = !r || s.watching || s.check === 'done';
      if (n > 1 || !orders) out.push([n > 1 ? `Continue ${count(n, noun)}` : `Continue ${words(s.items[0])}`,
        !ready ? 'todo' : started === n ? 'done' : s.sending ? 'now' : started ? 'part' : 'todo', n > 1 && ready && started > 0 && `${started} of ${n}`]);
      out.push([`${orders ? 'Issue, deliver' : 'Deliver'} and check live`, done === n ? 'done' : !ready || !started ? 'todo' : s.items.some(moves) ? 'now' : 'part', n > 1 && ready && started > 0 && `${done} of ${n}`]);
    }
    return out;
  }
  const STATE = { done: ['✓', 'Done'], now: ['…', 'Now'], todo: ['–', 'Next'], failed: ['×', 'Stopped'], part: ['–', 'Open'] };
  const stepList = (s) => html`<ol class="repair-steps">${steps(s).map(([text, state, note]) => html`<li class="is-${state}">
    <span class="repair-mark" aria-hidden="true">${STATE[state][0]}</span><span>${text}${note && html`<small>${note}</small>`}</span><span class="visually-hidden">${STATE[state][1]}</span></li>`)}</ol>`;

  const destinations = (s, x) => x.destinations.length > 0 && html`<ul class="repair-places">${x.destinations.map((d) => html`<li class="break">${V.destinationReview(d, s.manifests?.find((m) => m.type === x.adapter))}</li>`)}</ul>`;
  /** What became of earlier work of this repair, with its own way on. */
  const earlier = (s) => s.past?.length > 0 && html`<div class="repair-open"><p>Continued earlier and stopped for another reason since. This does not start ${s.past.length === 1 ? 'it' : 'them'} again.</p>
    <ul class="spaced-list">${s.past.map((x) => html`<li class="break"><strong>${the(words(x))}.</strong> ${why(s, x)}</li>`)}</ul></div>`;
  const opening = (x) => x.windowOpensAt && html`<p>Starts by itself ${dateTime(x.windowOpensAt)}. Nothing new is delivered there before that. To start it now, choose Deliver now on <a href="#deployments/${x.deliveryId}">the delivery</a>.</p>`;
  /** Everything of this repair with where it goes, before it starts. */
  function plan(s) {
    const some = able(s), held = s.items.filter((x) => x.state === 'approval' || (x.state === 'stopped' && !x.canContinue)), later = some.filter((x) => x.windowOpensAt);
    const row = (x) => html`${s.items.length > 1 ? html`<strong>${nameOf(x)}</strong>` : x.destinations.length > 0 && html`<p>Where it goes:</p>`}${opening(x)}
      ${held.includes(x) && html`<p>Stays stopped. ${why(s, x)}</p>`}${destinations(s, x)}`;
    if (!s.items.length || (s.items.length === 1 && s.items[0].kind === 'order' && !held.length)) return '';
    if (s.items.length === 1) return html`<div class="repair-names">${row(s.items[0])}</div>`;
    const list = html`<ul class="spaced-list">${s.items.map((x) => html`<li class="break">${row(x)}</li>`)}</ul>`;
    if (s.items.length <= 3) return html`<div class="repair-names">${list}</div>`;
    return html`${later.length > 0 && html`<p>${count(later.length, 'delivery')} ${later.length === 1 ? 'starts' : 'start'} later, when the system may get something new.</p>`}
      ${held.length > 0 && html`<p>${count(held.length, held[0].kind)} ${held.length === 1 ? 'stays' : 'stay'} stopped for now.</p>`}
      <details class="repair-names"><summary>Show all ${s.items.length}${s.items[0].kind === 'delivery' && ' and where they go'}</summary>${list}</details>`;
  }
  /** One sentence about what the button leads to. */
  function next(s) {
    // After a refusal the others are still on their way back.
    const work = s.items.filter((x) => x.canContinue || moves(x)), n = work.length;
    const what = n > 1 ? `${count(n, work[0].kind)} continue` : n ? `${words(work[0])} continues` : '';
    if (s.repair.type === 'connection_profile') return `VERNIMP signs in to ${s.repair.name} once${what ? `. If that works, ${what}` : ''}.`;
    return n > 1 ? `VERNIMP tries it with one order. If that works, the other ${count(n - 1, 'order')} ${n === 2 ? 'continues' : 'continue'}.`
      : n ? `${the(what)}, which shows whether it works.` : 'No order waits. The next one uses it.';
  }

  const footer = (...buttons) => html`<div class="form-actions">${buttons}</div>`;
  const primary = (id, label) => html`<button type="button" class="primary" id="${id}">${label}</button>`;
  const close = (label = 'Close', tone = '') => html`<button type="button" class="${tone}" id="repair-close">${label}</button>`;

  /** Rows that are not finished, those with the same reason together. */
  function open(s) {
    const by = new Map();
    for (const x of s.items) {
      const said = text(s, x), key = said && html`${said}`.text;
      if (said) by.set(key, [...(by.get(key) || []), x]);
    }
    return html`${[...by.values()].map((items) => html`<div class="repair-open"><p>${items.length === 1 ? html`<strong>${the(words(items[0]))}.</strong> ` : html`<strong>${count(items.length, items[0].kind)}.</strong> `}${text(s, items[0])}</p>
      ${items.length > 1 && html`<details class="repair-names"><summary>Show all ${items.length}</summary><ul class="spaced-list">${items.map((x) => html`<li class="break">${nameOf(x)}</li>`)}</ul></details>`}</div>`)}`;
  }

  function endTitle(s) {
    const n = s.items.length, x = s.items[0], live = s.items.filter((i) => i.state === 'live').length;
    const done = s.items.filter(finished).length;
    if (!n) return s.saved && s.entering ? 'The new credential is saved' : s.repair ? `Nothing waits for ${s.repair.name}` : 'This is solved';
    if (n > 1) return live === n ? `${n} certificates are served, seen live` : done === n ? `All ${count(n, x.kind)} are done` : `${done} of ${count(n, x.kind)} ${done === 1 ? 'is' : 'are'} done`;
    if (x.state === 'live') return x.consumer ? `${x.consumer.name} serves the new certificate, seen live` : `${x.certificate.name} serves the new version, seen live`;
    if (x.state === 'ended') return `${the(words(x))} ${{ closed: 'was closed', replaced: 'was replaced' }[x.reason] || 'no longer exists'}`;
    if (x.reason === 'not_delivered') return `${x.certificate.name} was not delivered everywhere`;
    if (x.state === 'done') return `${the(words(x))} is done${finished(x) ? '' : x.places.some((p) => p.seen === 'right') ? ', but not seen live everywhere' : ', but not seen live yet'}`;
    if (x.canContinue && !s.sent.has(x.jobId)) return `${the(words(x))} has not started`;
    return `${the(words(x))} ${{ waiting: 'goes on later', approval: 'needs an approval' }[x.state] || 'stopped'}`;
  }

  /** What each place serves, with the time it was seen. What was there earlier is never shown as the present. */
  function proof(s, x) {
    if (!x?.places.some((p) => p.servedNotAfter || p.installedVersion)) return ''; // nothing was seen yet
    const version = (p) => p.servedVersion ? `Version ${p.servedVersion}, until ${date(p.servedNotAfter)}` : p.servedNotAfter ? `Another certificate, until ${date(p.servedNotAfter)}` : 'Not seen yet';
    const row = (term, words) => html`<div><dt>${term}</dt><dd>${words}</dd></div>`;
    const many = x.places.length > 1;
    return html`<dl class="repair-proof">${x.places.map((p) => {
      const was = s.before.get(x.jobId)?.find((b) => b.bindingId === p.bindingId && b.endpoint === p.endpoint);
      const now = p.seen === 'right', earlier = p.servedVersion > 0 && p.servedVersion !== p.currentVersion;
      return html`${many && html`<div class="repair-place"><dt>Place</dt><dd><strong>${placeName(p, !x.consumer)}</strong></dd></div>`}
        ${p.seen === 'cannot' ? row('Installed', p.installedVersion ? html`Version ${p.installedVersion}${p.installedAt && html`, ${when(p.installedAt)}`}. VERNIMP cannot check it live.` : 'VERNIMP cannot check it live.')
          : row(now ? 'Serves now' : earlier ? 'Earlier version' : 'Last known', version(p))}
        ${p.checkedAt && p.seen !== 'cannot' && row(now ? 'Seen live' : 'Last seen', when(p.checkedAt))}
        ${now && was?.servedVersion > 0 && was.servedVersion !== p.servedVersion && row('Before', html`${version(was)}${was.checkedAt && html`, seen ${when(was.checkedAt)}`}`)}`;
    })}</dl>`;
  }
  const proofs = (s) => s.items.length === 1 ? proof(s, s.items[0])
    : s.items.some((x) => proof(s, x)) && html`<details class="repair-names"><summary>Show what each place serves</summary>${s.items.map((x) => proof(s, x) && html`<p class="break"><strong>${nameOf(x)}</strong></p>${proof(s, x)}`)}</details>`;

  /** Lists that a person opened stay open while the state behind them moves. */
  function redraw(host, markup) {
    const opened = [...host.querySelectorAll('details')].map((d) => d.open);
    put(host, markup);
    host.querySelectorAll('details').forEach((d, i) => { if (opened[i]) d.open = true; });
  }

  function draw(s) {
    if (!alive(s)) return;
    const heading = title(s);
    if ($('#modal-title', s.root).textContent !== heading) $('#modal-title', s.root).textContent = heading;
    const r = s.repair;
    let body = '', actions = '';
    if (s.phase === 'reading') { body = html`<p>Reading what stopped…</p>`; actions = footer(close('Cancel')); }
    if (s.phase === 'error') { body = html`<p class="error-text" role="alert">${s.problem}</p>`; actions = footer(close(), !s.refused && primary('repair-read', 'Read again')); }
    if (s.phase === 'unknown') { body = html`<p>${s.problem}</p>`; actions = footer(close(), primary('repair-read', 'Check what happened')); }
    if (s.phase === 'note') { body = note(s); actions = footer(close()); }
    if (s.phase === 'ready') {
      const silent = r.kind === 'silent';
      body = html`${s.problem ? html`<p class="error-text" role="alert">${s.problem}</p>` : html`<p>${silent ? V.causes.sentence(s.cause, `${r.name} did not answer.`) : `The credential was replaced. ${next(s)}`}</p>`}
        ${s.problem && s.saved && html`<p>The new credential is saved.</p>`}
        ${silent && html`<p>${next(s)}</p>`}${stepList(s)}${plan(s)}${earlier(s)}`;
      actions = footer(close('Cancel'), r.type === 'dns_profile' && s.kind?.fields?.length > 0 && html`<button type="button" id="repair-enter">Replace credential…</button>`,
        r.type === 'connection_profile' && silent && button('Change address…', { action: 'change-management-address', data: { id: r.id } }),
        primary('repair-go', s.changed ? 'Check and continue' : s.problem ? 'Check again' : silent ? 'Check now' : 'Check and continue'));
    }
    if (s.phase === 'work') {
      body = html`${s.problem && html`<p class="error-text" role="alert">${s.problem}</p>`}${stepList(s)}${!s.sending && open(s)}${!s.sending && earlier(s)}
        <p class="muted">${s.sending ? 'Sending…' : 'The work goes on if you close this window.'}</p>`;
      actions = footer(close());
    }
    if (s.phase === 'end') {
      const held = own(s);
      const again = s.items.some((x) => s.sent.has(x.jobId) ? x.state === 'done' && !finished(x) : x.canContinue) ? 'Read again' : tryable(s) ? 'Try again' : '';
      const main = held ? primary('repair-approve', s.items.length > 1 ? `Review the approval for ${nameOf(held)}…` : 'Review the approval…') : again ? primary(again === 'Try again' ? 'repair-retry' : 'repair-read', again) : '';
      body = html`${!s.items.length && html`<p>${s.saved && s.entering ? next(s) : `Nothing is stopped ${r ? `at ${r.name}` : 'here'} any more.`}</p>`}
        ${proofs(s)}${open(s)}${earlier(s)}`;
      actions = main ? footer(close('Done'), main) : footer(close('Done', 'primary'));
    }
    const markup = html`<div class="form"><div class="editor-fields">${body}</div>${actions}</div>`;
    if (markup.text === s.drawn) return;
    const had = s.host.contains(document.activeElement) || document.activeElement === document.body || s.fresh;
    s.fresh = s.phase === 'reading';
    const id = document.activeElement?.id;
    redraw(s.host, markup);
    s.drawn = markup.text;
    if (had) ((id && document.getElementById(id)) || $('.form-actions .primary', s.host) || $('#repair-close', s.host))?.focus();
    const current = steps(s).find(([, state]) => state === 'now');
    s.status.textContent = s.phase === 'work' ? current ? `Now: ${current[0]}` : '' : heading;
    const on = (id, run) => { const b = $('#' + id, s.host); if (b) b.onclick = run; };
    on('repair-close', () => V.ui.requestModalClose());
    on('repair-read', () => start(s));
    on('repair-go', () => go(s));
    on('repair-retry', () => retry(s));
    on('repair-enter', () => enter(s));
    on('repair-approve', () => approve(s, own(s)));
    s.host.querySelectorAll('[data-repair-again]').forEach((b) => { b.onclick = () => go(s); });
  }

  /** A cause that has no input in this dialog: what to do, in the words of the catalogue. */
  function note(s) {
    const c = s.cause, r = s.repair;
    const block = (ctx) => c ? V.causes.block(c, { key: 'repair', ...ctx }) : html`<p>${s.row?.summary || s.focus?.error || 'No cause was recorded.'}</p>`;
    if (r && !s.allowed) return html`${block({ step: false })}<p>${V.repair.ask(r)}</p>`;
    if (r && !s.thing) return html`${block({ step: false })}<p>${the(V.repair.WORDS[r.type])} ${r.name} no longer exists.${r.type !== 'connection_profile' && ' Change the certificate to choose another.'}</p>`;
    if (r) return html`${block({ step: false })}<p>Renew its access on its own page. ${linkButton(`Open ${r.name}`, V.repair.pageOf(r), 'primary')}</p>`;
    const again = able(s).length > 0 && V.ui.may(s.items[0].kind === 'order' ? 'manage' : 'deploy') && !api.isSample()
      ? html`<button type="button" class="primary" data-repair-again>Check again</button>` : '';
    return block({ again, retry: again, certificateHref: s.items[0] && `#certificates/${s.items[0].certificate.id}` });
  }

  const work = (s) => html`<p>${next(s)}</p>${plan(s)}${earlier(s)}`;
  /** The form with the one thing that is missing. */
  function enter(s, problem = '') {
    if (!alive(s)) return;
    let picked = [];
    const { dnsFields, dnsParts, dnsCredential, eabFields, parseCredential, setupHelp } = V.credentialForms;
    const r = s.repair, dns = r.type === 'dns_profile', eab = r.kind === 'eab';
    s.phase = 'input'; s.entering = true; s.saved = false; s.check = ''; s.problem = ''; s.drawn = '';
    $('#modal-title', s.root).textContent = title(s);
    const connection = !dns && !eab;
    const saveDNS = dns && V.forms.dnsRevision(s.thing);
    const source = V.stores.choice(s.thing?.fromStore), parts = dns ? dnsParts(s.kind) : V.stores.connectionParts(s.kind);
    const check = connection && s.thing.status === 'credential_rejected' && s.kind;
    V.forms.mount(s.host, {
      id: 'repair-form', labelledBy: 'modal-title', submit: connection || able(s).length ? (first(s) ? 'Save and check' : 'Replace and check') : first(s) ? 'Save' : 'Replace credential', clearSecrets: true, onCancel: () => V.ui.requestModalClose(),
      intro: html`<div id="repair-plan">${work(s)}</div>${connection && setupHelp(s.kind)}
        ${check && html`<p><button type="button" class="link-button" id="repair-stored">Check the stored credential again</button></p>`}`,
      fields: dns ? source.wrap(dnsFields(s.kind), parts) : eab ? eabFields(true, 'You find both in your account at the CA.')
        : source.wrap([{ name: 'token', label: `New ${secret(s)}`, type: 'secret', required: true, hint: s.kind?.connection ? 'Enter the credential value or JSON object required by this service.' : 'Stored encrypted. It replaces the old one.' }], parts),
      async onSubmit(v) {
        picked = shown(s);
        const fromStore = eab ? undefined : source.read(v, parts);
        const send = () => dns ? ['setDnsCredential', { credential: dnsCredential(s.kind, v), fromStore }] : eab ? ['setCaEab', { eabKid: v.eabKid, eabHmacKey: v.eabHmacKey }]
          : ['setConnectionCredential', fromStore ? { fromStore } : { token: s.kind?.connection ? parseCredential(v.token) : v.token }];
        const question = connection && { action: 'credential_replace', connectionProfileId: r.id };
        s.touched = true;
        if (question && (await V.approvals.need(question)).required !== 'none') {
          approveToken(s, question, send, picked);
          return V.forms.CANCELLED;
        }
        const [name, body] = send();
        try {
          if (dns) return await saveDNS((revision) => call(name, r.id, { ...body, revision }));
          return await call(name, r.id, body);
        } catch (error) {
          if (!error.unreachable) throw error;
          lost(s, SAVED);
          return V.forms.CANCELLED;
        }
      },
      // The form is done here. It would keep the dialog from closing for as long as it waited.
      onSuccess: (revision) => {
        // A provider can reject our own replacement. Retry against exactly what we saved.
        if (dns && revision) s.thing.credentialRevision = revision;
        s.saved = true;
        go(s, picked);
      },
    });
    refresh(s);
    const field = s.host.querySelector('[data-field] :is(input[type=password], textarea, input)');
    if (problem && field) {
      const text = s.host.querySelector(`#${field.id}-error`);
      field.setAttribute('aria-invalid', 'true');
      if (text) text.textContent = problem;
    }
    const again = $('#repair-stored', s.host);
    if (again) again.onclick = () => { s.entering = false; go(s); };
    s.status.textContent = '';
    field?.focus();
    if (V.ui.activeEditor()) V.ui.activeEditor().dirty = false;
  }

  /** What is shown stays what is there while somebody types or reads and attempts go by. */
  async function refresh(s) {
    const phase = s.phase, mark = s.refresh = {};
    const here = () => alive(s) && s.phase === phase && s.refresh === mark;
    while (s.items.some((x) => x.state === 'running' || x.reason === 'next_attempt')) {
      await pause(1500);
      if (!here()) return;
      const before = s.items;
      try { await look(s); } catch { continue; }
      if (!here()) return;
      if (!s.items.length) { s.items = before; continue; }
      if (phase === 'ready') { draw(s); continue; }
      const host = $('#repair-plan', s.host), markup = work(s);
      if (host && host.dataset.drawn !== markup.text) { redraw(host, markup); host.dataset.drawn = markup.text; }
    }
  }

  const SAVED = 'It is not known whether the new credential was saved. Nothing else was started.';
  const STARTED = 'It is not known whether the work continued.';
  const UNKNOWN = 'unknown';
  /** After a request without an answer nothing can be started here before the state was read again. */
  function lost(s, unknown) {
    s.phase = 'unknown';
    s.problem = `The server did not answer. ${unknown}`;
    s.drawn = '';
    draw(s);
  }

  /** The existing approval, in this dialog. Backing out of it leads back here. */
  async function approval(s, spec, onDone) {
    const result = await V.approvals.perform({ hasKey: false, unknown: UNKNOWN, ...spec, followUp: async (result) => { s.touched = true; frame(s); onDone(result); } });
    if (result === UNKNOWN) { s.touched = true; frame(s); return UNKNOWN; }
    if (result !== V.forms.CANCELLED || V.app.expired) return '';
    // A refused attempt clears the credential and says why.
    const why = $('#modal').open ? $('#modal-body [role=alert]')?.textContent.trim() : '';
    frame(s);
    return why || 'cancelled';
  }
  async function approveToken(s, question, send, picked) {
    let done = send;
    const why = await approval(s, {
      heading: `Replace the credential of ${s.repair.name}`, confirm: 'Replace and check', question,
      body: html`<p class="repair-dialog">${s.repair.name} is a production connection or is used in production. The new credential is sent after the approval. ${next(s)}</p>`,
      subjects: [{ type: 'connection_profile', id: s.repair.id, name: s.repair.name, environment: s.thing.environment }], confirmObject: { type: 'connection_profile', id: s.repair.id },
      request: () => { const [name, body] = done(); done = null; return [name, { params: { id: s.repair.id }, body }]; }, discard: () => { done = null; },
    }, () => { s.saved = true; go(s, picked); });
    if (!why) return;
    if (why === UNKNOWN) return lost(s, SAVED);
    enter(s, why === 'cancelled' ? '' : why);
  }
  /** An approval that this dialog can ask for. The approval of a later delivery belongs to that delivery. */
  const own = (s) => s.items.find((x) => x.state === 'approval' && !x.reason);
  async function approve(s, x) {
    const order = x.kind === 'order', r = x.affected && s.repair;
    const why = await approval(s, {
      heading: `Continue ${words(x)}`, confirm: `Continue the ${x.kind}`, question: { action: 'retry', jobId: x.jobId },
      body: html`<div class="repair-dialog">${order ? html`<p>Resumes the order where it stopped. If the order never reached the CA, a new one may be created there, which counts against its rate limits.</p>`
        : html`<p>VERNIMP reads back the result before repeating a failed step. It reuses the same certificate and nothing is ordered from the CA.</p>${opening(x)}${destinations(s, x)}`}</div>`,
      subjects: [{ type: 'certificate', id: x.certificate.id, name: x.certificate.name }, ...(order ? [] : [{ type: 'consumer', id: x.consumer.id, name: x.consumer.name }]), { type: 'job', id: x.jobId, name: the(words(x)) }],
      confirmObject: order ? { type: 'certificate', id: x.certificate.id } : { type: 'consumer', id: x.consumer.id },
      request: () => ['continueRepair', { body: { ...(r && { type: r.type, id: r.id, kind: r.kind }), items: [{ jobId: x.jobId, review: x.review }] } }],
    }, ({ items: [answer] }) => {
      took(s, [answer]);
      if (!r && !s.jobs.includes(x.jobId)) s.jobs.push(x.jobId);
      Object.assign(s, { asked: false, phase: 'work' });
      if (answer.error) s.asked = true; // the approval stands, and the button asks again
      draw(s);
      follow(s);
    });
    if (why === UNKNOWN) return lost(s, STARTED);
    if (why) { s.phase = 'end'; s.drawn = ''; draw(s); }
  }

  // ---- check, then continue --------------------------------------------------------------------
  const refused = (s, why) => {
    if (!alive(s)) return;
    s.check = 'failed';
    s.sent = new Set();
    sort(s, [...s.items, ...s.past]);
    if (s.repair.kind === 'silent') { s.phase = 'ready'; s.problem = why; s.entering = false; draw(s); return refresh(s); }
    enter(s, `${why} Enter another one.`);
  };
  /** What the server did with each piece. Without an error it goes on, by this request or already. */
  function took(s, items) {
    for (const x of items) {
      if (x.error) s.refusals.set(x.jobId, x.error); else { s.sent.add(x.jobId); s.refusals.delete(x.jobId); }
    }
  }

  /** Continues exactly what this dialog showed at the click. The server decides about each piece and does the rest without the browser. */
  async function go(s, picked = shown(s), again = false) {
    const agreed = new Map(s.items.map((x) => [x.jobId, said(x)]));
    if (V.ui.activeEditor()) V.ui.activeEditor().dirty = false;
    if (!s.repair && !picked.length) return start(s);
    const r = s.repair;
    const halt = (problem, changed = false) => { Object.assign(s, { sending: false, problem, changed, entering: false, check: '', phase: r ? 'ready' : 'error' }); draw(s); };
    Object.assign(s, { phase: 'work', problem: '', changed: false, check: r ? 'now' : '', sending: true, touched: true, asked: false, drawn: '', refusals: new Map(),
      // An attempt that runs at the click already asks whether it answers now. One with an earlier credential proves nothing.
      sent: new Set(r?.kind === 'silent' ? s.items.filter((x) => x.state === 'running').map((x) => x.jobId) : []) });
    draw(s);
    if (picked.length || r?.type === 'connection_profile') {
      let answer;
      try {
        answer = await api.call('continueRepair', { body: { ...(r && { type: r.type, id: r.id, kind: r.kind }), items: picked } });
      } catch (error) {
        if (!alive(s)) return;
        s.sending = false;
        if (error.unreachable) return lost(s, r?.type === 'connection_profile' ? `It is not known whether the sign-in worked${picked.length ? ' and the work continued' : ''}.` : STARTED);
        if (r && V.repair.of(error.cause, r)?.kind === 'credential') {
          s.thing.status = 'credential_rejected';
          r.kind = 'credential';
          return refused(s, `${r.name} rejected this ${secret(s)}.`);
        }
        halt(say(error));
        s.check = 'failed';
        draw(s);
        return refresh(s);
      }
      took(s, answer.items);
      if (!r) s.jobs = [...new Set([...s.jobs, ...s.sent])];
      if (r && picked.length && !answer.items.some((x) => !x.error)) {
        // Nothing started. When that is because something else is there now, it is shown before anybody decides again.
        try { await look(s); } catch { /* follow reads it again */ }
        if (picked.some((p) => s.items.some((x) => x.jobId === p.jobId && x.canContinue && x.review !== p.review))) {
          // Only VERNIMP's own attempt came in between: what the person read and agreed to is still the same.
          if (!again && picked.every((p) => agreed.has(p.jobId) && agreed.get(p.jobId) === said(s.items.find((x) => x.jobId === p.jobId)))) return go(s, shown(s).filter((p) => agreed.has(p.jobId)), true);
          s.refusals = new Map();
          halt('What continues has changed. Check it before you start it.', true);
          return refresh(s);
        }
      }
    }
    s.sending = false;
    if (r?.type === 'connection_profile') s.check = 'done';
    return follow(s);
  }

  // ---- until it is served ------------------------------------------------------------------------
  /** Work that this dialog continued and that stopped at the same thing again, whatever is wrong with it now. */
  function same(s) {
    const r = s.repair;
    return r && s.items.find((x) => {
      if (!s.sent.has(x.jobId) || (x.state !== 'stopped' && x.state !== 'waiting') || !['', 'next_attempt'].includes(x.reason || '')) return false;
      const found = V.repair.of(x.cause, r);
      // Something that did not answer is asked again by the server in a moment. That is watched, not reported.
      return found?.type === r.type && found.id === r.id && !(found.kind === 'silent' && moves(x));
    });
  }

  /** Shows what the server says until nothing moves without a person or a later time. */
  async function follow(s) {
    const began = V.ui.clock.now();
    for (let missed = 0; alive(s);) {
      try {
        await look(s);
        missed = 0;
        s.problem = '';
      } catch (error) {
        if (error.status === 401) return;
        if (++missed === 5) { s.phase = 'error'; s.problem = `${say(error)} What was started goes on without this window.`; return draw(s); }
        s.problem = `${say(error)} Trying again.`;
      }
      if (!alive(s) || V.app.expired) return;
      if (!missed) {
        const again = same(s);
        if (again) {
          s.repair.kind = V.repair.of(again.cause, s.repair).kind;
          s.cause = again.cause;
          return refused(s, `${again.cause.code === 'credential_rejected' && s.saved ? `${s.repair.name} rejected this ${secret(s)}.` : V.causes.sentence(again.cause)}${again.state === 'waiting' ? ` Next automatic attempt: ${dateTime(again.at)}.` : ''}`);
        }
        if (s.repair && !s.watching && s.repair.type !== 'connection_profile') {
          const mine = s.items.filter((x) => s.sent.has(x.jobId));
          s.check = mine.some((x) => x.passed || ['live', 'done'].includes(x.state)) ? 'done' : mine.some(moves) ? 'now' : mine.length ? 'failed' : '';
        }
        if (!s.items.some(moves)) return end(s);
      }
      draw(s);
      await pause(V.ui.clock.now() - began < 60000 ? 1500 : 5000);
    }
  }

  function end(s) {
    // An attempt that this dialog did not start stopped at something that is repaired here.
    if (s.items.some((x) => (s.watching || x.affected) && x.state === 'stopped' && !s.sent.has(x.jobId) && !s.refusals.has(x.jobId) && V.repair.of(x.cause, s.repair))) return start(s);
    const held = own(s);
    if (held && !s.asked && s.allowed) { s.asked = true; return approve(s, held); }
    s.phase = 'end';
    s.touched = true; // the page behind may still show what is solved
    draw(s);
  }

  const tryable = (s) => s.items.find((x) => x.state === 'stopped' && !x.reason && (V.repair.of(x.cause, s.repair) || V.causes.retryable(x.cause)));
  /** What stopped again is read again: it may need another input now, or one that this dialog does not have. */
  function retry(s) {
    const x = tryable(s);
    s.repair = null;
    s.target = { name: s.target.name, ...(x.kind === 'order' ? { job: x.jobId } : { delivery: x.deliveryId }) };
    return start(s);
  }

  // ---- opening -----------------------------------------------------------------------------------
  async function start(s) {
    Object.assign(s, { phase: 'reading', items: [], sent: new Set(), refusals: new Map(), saved: false, past: [], entering: false, check: '', problem: '', changed: false, sending: false, asked: false, watching: false, drawn: '' });
    draw(s);
    try {
      await read(s);
    } catch (error) {
      if (error.status === 401) return;
      s.phase = 'error';
      s.refused = error.status === 403;
      s.problem = say(error);
      return draw(s);
    }
    if (!alive(s)) return;
    const r = s.repair, waiting = halted(s);
    s.where = s.thing ? [s.thing.name, r.type === 'connection_profile' ? s.kind?.display_name || 'Connection' : r.type === 'dns_profile' ? s.kind?.displayName || 'DNS provider' : 'Certificate authority',
      (V.ui.ENVIRONMENTS[s.thing.environment] || 'Production').toLowerCase()].join(', ') : '';
    const description = $('.editor-description', s.root);
    if (description) description.textContent = s.where || '';
    // An approval that is missing is the repair: the server's own question goes straight to it.
    const question = s.focus?.approvalQuestion;
    if (question && s.allowed && waiting.length) {
      if (question.action === 'standing') return V.approvals.standingDialog(question.certificateId);
      s.repair = null;
      return approve(s, waiting.find((x) => x.jobId === s.focus.id) || waiting[0]);
    }
    const ended = s.items.length > 0 && s.items.every((x) => x.state === 'ended');
    if (!waiting.length && s.items.length && !ended) { s.phase = 'work'; s.watching = true; draw(s); return follow(s); }
    if (r && (!s.allowed || !s.thing || !V.repair.here(r, s.thing, s.kind))) s.phase = 'note';
    else if (!r) {
      if (ended || (!s.cause && !s.row)) return end(s);
      s.phase = 'note';
    } else if (r.kind === 'silent') {
      if (!waiting.length && !s.row) return end(s);
      s.phase = 'ready';
    } else if (!stored(s)) return enter(s);
    else if (waiting.length) { s.phase = 'ready'; s.saved = true; } else return end(s);
    draw(s);
    if (s.phase === 'ready') refresh(s);
  }

  function show(target, invoker) {
    const s = { target, invoker, phase: 'reading', items: [], past: [], jobs: [], sent: new Set(), refusals: new Map(), before: new Map(), repair: null, where: '' };
    frame(s);
    return start(s);
  }

  /**
   * Opens the repair of an incident, an order (job) or a delivery, as the API returns it, or of
   * { type, id, kind, name, job, delivery, incident } with IDs.
   */
  function openRepair(x, invoker = document.activeElement) {
    const target = x.certificates && x.object ? { incident: x.id, name: x.object.name }
      : x.versionId && x.consumerId ? { delivery: x.id, name: x.consumerName }
      : x.subjectType ? { job: x.id } : { ...x };
    return show(target, invoker);
  }

  V.repairDialog = { open: openRepair };
  V.actions.register('open-repair', (el) => {
    el.closest?.('[popover]')?.hidePopover();
    return openRepair({ ...el.dataset }, el);
  });
})();
