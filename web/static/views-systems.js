// Systems: one list and one page for everything that uses a certificate. The page answers what runs here, whether it is
// right, and what to do if not. State, places and incidents are the server's (GET /systems). What an administrator can
// set or do besides comes from the consumer, the connection and the host behind the system; their views draw it.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui, parts, model } = V;
  const { html, $, put, title, empty, date, button, linkButton, may, rowMenu } = ui;
  const { views } = V;
  const load = (name, params) => api.call(name, params && { params });
  const href = (id) => '#systems/' + encodeURIComponent(id);
  const consumerHref = (id, query) => `#consumers/${encodeURIComponent(id)}${query ? '?' + new URLSearchParams(query) : ''}`;
  const scoped = () => ui.role() === 'scoped';
  const manages = () => may('manage') && !api.isSample();
  // The next step at a system. Sample data shows it too, as on the page of a certificate: its dialog says that nothing is sent.
  const repairs = () => may('manage');
  const { tag } = parts;
  // The server describes a type and a place in full. A list and a sentence need the name alone.
  const plain = (text) => String(text || '').replace(/\s*\([^)]*\)/g, '').trim();
  const platformOf = (host) => host?.linux ? 'Linux' : host?.agent_version ? 'Windows' : '';
  const typeOf = (s) => s.via === 'this_server' ? 'This server' : platformOf(s.host) ? platformOf(s.host) : s.via === 'agent' ? 'Computer with an agent' : plain(s.type);
  /** A time where a cell or a value begins with it: "Today, 06:12 CET". */
  const at = (iso) => html`<span class="system-time">${parts.moment(iso)}</span>`;
  const inspect = (h) => V.hostInspection.rowAction(h);
  const count = (n, one, many) => `${n} ${n === 1 ? one : many}`;

  /** Whoever may only read gets no button here: one that never works at every place would only be in the way. */
  const checkLive = (data, b, options) => V.pieces.deliveryAccess('deploy', b?.teamManaged ?? data.teamManaged).allowed && V.bindingCheckButton(data, b, options);

  // ---- the server's state in words ------------------------------------------------------------
  const NOT_SEEN = { never: 'Not seen yet', stale: 'Not known now' };
  /**
   * The state of a system in the list, in the same words as on its page. When a place is the reason, the server names it
   * (`place`) and it gets its one verdict. Otherwise the server names what waits (`reason`).
   */
  const stateOf = (s) => s.place && !(s.status.code === 'ends_soon' && s.place.seen === 'right') ? parts.verdict(s.place, s.status).words : s.reason?.text || parts.STATES[s.status.code] || NOT_SEEN[s.seen] || 'Not known now';
  // What an administrator has to look at first. Within a state the earliest date counts.
  const ORDER = ['ended', 'revoked', 'leaked', 'failed', 'ends_soon', 'not_right', 'not_accepted', 'act', 'ca_decides', 'stale', 'never', 'unused', 'running', 'cannot_see', 'ok', 'paused'];
  const FAR = 1e13;
  const rank = (s) => ORDER.indexOf(s.status.code !== 'not_seen' ? s.status.code : s.status.level === 'amber' ? 'act' : s.seen) * FAR + (Date.parse(s.servedNotAfter) || FAR - 1);
  const SHOWN = [['open', parts.NEEDS_YOU], ['ok', 'Checked and right'], ['unknown', 'Not seen'], ['unused', 'Without certificate']];
  const group = (s) => parts.needsYou(s.status) ? 'open' : ['ok', 'unused'].includes(s.status.code) ? s.status.code : ['not_seen', 'cannot_see', 'undelivered'].includes(s.status.code) ? 'unknown' : '';
  const seenLive = (seen) => ['right', 'old', 'other'].includes(seen);
  const ending = (s) => ['ended', 'ends_soon'].includes(s.status.code);
  /** The end that makes the state red was seen too long ago. Nothing is known about now, so nobody can say that it needs a renewal. */
  const unsure = (s) => ending(s) && s.place?.seen === 'stale';
  // Only what was seen live has an end. What was seen once and is not known now has none, unless that end is the reason.
  const until = (s) => ending(s) && s.place ? s.place.servedNotAfter : seenLive(s.seen) && s.servedNotAfter;

  // ---- addresses of the three lists and pages that were here before -----------------------------
  const OLD_STATES = { active: '', Attention: 'open' };
  /** The list with the question of an old address. Words of the old lists that this one does not have are left out. */
  function listRoute(query, params = {}, via = '') {
    const wanted = query.get('state');
    const state = SHOWN.some(([id]) => id === wanted) ? wanted : OLD_STATES[wanted] || '';
    const known = new URLSearchParams([...query].filter(([key]) => !['state', 'show', 'mode'].includes(key)));
    if (/^-?(?!state|name|until|environment|team|delivered|agent|seen|certificate)/.test(known.get('sort') || 'name')) known.delete('sort');
    if (/^paused$/i.test(wanted)) known.set('q', [known.get('q'), 'Paused'].filter(Boolean).join(' '));
    if (state) known.set('state', state);
    if (via) known.set('type', via);
    return { name: 'systems', params, redirect: '#systems' + (known.size ? '?' + known : '') };
  }
  const pageRoute = (id, query) => ({ name: 'system', params: { id, ...(query.get('place') ? { binding: query.get('place') } : {}) } });

  // ---- the list -------------------------------------------------------------------------------
  /** Whether this person can add a certificate to the system in the guided way. */
  const securable = (s) => manages() && s.connectionId && s.via !== 'this_server' && s.agent?.state !== 'pending';
  function rowActions(s, data, drawer = false) {
    const c = s.consumers.length === 1 && data.consumers.find((x) => x.id === s.consumers[0].id);
    const host = data.hosts.find((h) => h.id === s.hostId);
    const look = inspect(host);
    const own = c && c.adapterType && s.via !== 'this_server' && !c.systemManaged;
    const pause = own && !api.isSample() && (may('manage') || V.teamCanManageConsumer(data.teams, c));
    const secure = securable(s);
    if (data.selected) return (secure || (c && manages() && !c.systemManaged)) && linkButton(html`Use here<span class="visually-hidden">: ${s.name}</span>`, useHref(s, data));
    if (!secure && !pause && !look) return '';
    const actions = html`
      ${secure && linkButton('Add a certificate here…', V.secure.href(s.connectionId))}
      ${look}
      ${pause && button(c.paused ? 'Resume deliveries' : 'Pause deliveries', { action: 'pause-consumer', data: { id: c.id, paused: String(!c.paused) } })}
      ${own && manages() && button('Rename…', { action: host ? 'rename-host' : 'rename-consumer', data: { id: host ? host.id : c.id } })}
      `;
    return drawer ? actions : parts.rowMore(`system-actions-${s.id}`, s.name, actions);
  }
  // A certificate that was taken over brings the address where it was found to the form of the place.
  const taken = ({ selected, at, sni }) => ({ certificate: selected.id, ...(at ? { at } : {}), ...(at && sni ? { sni } : {}) });
  const useHref = (s, data) => s.connectionId ? V.secure.href(s.connectionId, { certificate: data.selected.id, consumer: s.consumers.length === 1 && s.consumers[0].id }) : `${consumerHref(s.consumers[0].id)}/bind?${new URLSearchParams(taken(data))}`;

  const { none } = parts;
  // A button of the page that the server's facts already name, in its words. They end in "…". Other words only say what to do.
  const AGENT_STEPS = { confirm: 'Compare and confirm…', resume: 'Compare and resume…', install: 'Install an agent…' };
  const agentWords = (h) => h && h.trouble !== 'copied' && !needsCode(h) && AGENT_STEPS[V.hostInspection.attention(h)?.does];
  /** What happens next at a system, as far as the server says it. The link leads to the page, and to the place that is the reason. It starts nothing. */
  function nextOf(s, data) {
    const { status: { code }, incident: i } = s, team = V.teamCanManageConsumer(data.teams, s.consumer);
    if (!parts.needsYou(s.status)) {
      if (code === 'running') return { words: parts.planned({ kind: 'running' }) };
      if (code === 'undelivered') return { words: s.place?.nextBy === 'vernimp' ? 'Delivers it by itself' : '' };
      if (code === 'unused' && securable(s)) return { words: 'Add a certificate…', href: V.secure.href(s.connectionId) };
      if (code === 'unused' && s.via === 'this_server') return manages() && ui.settingOpen('server') ? { words: 'Choose a certificate…', href: href(s.id) } : {};
      if (code === 'unused' && team) return { words: 'Add a certificate…', href: href(s.id) };
      if (['paused', 'unused'].includes(code)) return {};
      const plans = s.held.map((c) => c.next).filter((next) => next && parts.planned(next));
      const [first] = plans.sort((a, b) => (Date.parse(a.at) || Infinity) - (Date.parse(b.at) || Infinity));
      return { words: parts.planned(first), at: first?.at };
    }
    if (!team && !may('deploy')) return { words: 'Waits for an administrator' };
    const named = repairs() && (!i ? agentWords(s.host) : V.repair.step(i.cause, i.object)?.label || (firstDelivery(i) ? 'Approve the first delivery…' : toApprove(i) && !ending(s) ? 'Approve renewal…' : aboutAgent(i) && agentWords(s.host)));
    return { words: unsure(s) ? 'Check live' : named || { undelivered: 'Deliver it', failed: 'See why it failed' }[code] || 'See what to do',
      href: href(s.id) + (s.place ? '?place=' + encodeURIComponent(s.place.bindingId) : '') };
  }
  const listSpec = (data) => ({
    inventory: true, caption: 'Systems', noun: 'systems', placeholder: 'Name, address, type or certificate', sort: 'state',
    search: (s) => [s.name, typeOf(s), s.address, s.held.map((c) => c.name), s.consumers.map((c) => c.name), stateOf(s), ui.ENVIRONMENTS[s.environment], s.host?.hostname, s.host?.display_name, s.consumer?.ownerTeamName],
    ids: (s) => [s.id, s.hostId, ...s.consumers.map((c) => c.id)],
    filters: [
      { id: 'state', label: 'Show', all: 'All', value: group, options: SHOWN, scope: true },
      { id: 'type', label: 'Filter by type', all: 'All types', value: typeOf, match: (s, wanted) => wanted === 'agent' ? s.via === 'agent' : typeOf(s) === wanted,
        options: (items) => [...(items.some((s) => s.via === 'agent') ? [['agent', 'Computers with an agent']] : []), ...[...new Set(items.map(typeOf))].sort()] },
      V.tables.environmentFilter,
    ],
    columns: [
      { id: 'name', label: 'System', locked: true, value: (s) => s.name,
        cell: (s) => html`<div class="two-lines"><div><a href="${href(s.id)}" data-entry="${s.id}" aria-haspopup="dialog"><strong>${s.name}</strong></a>${V.parts.copyButton(s.name, 'name', s.id)}${tag(s.environment)}</div><div class="muted">${[typeOf(s), s.address].filter(Boolean).join(', ')}</div></div>` },
      { id: 'certificate', label: 'Certificate', value: (s) => s.held[0]?.name,
        cell: (s) => s.held.length ? html`<div><span class="break">${s.held[0].name}</span>${s.certificates > 1 && html` <span class="muted">+${s.certificates - 1}</span>`}</div>` : s.certificates ? count(s.certificates, 'certificate', 'certificates') : none },
      { id: 'state', label: 'State', fit: true, type: 'number', words: ['most urgent first', 'most urgent last'], value: rank, cell: (s) => parts.state(s.status.level, stateOf(s)) },
      { id: 'until', label: 'Until', fit: true, type: 'date', first: 'asc', value: until, cell: (s) => until(s) ? date(until(s)) : none },
      { id: 'next', label: 'Next', cell: (s) => s.host?.state === 'pending' && manages() && agentWords(s.host)
        ? confirmButton(s.host, 'link') : parts.next(s.next) },
      { ...V.tables.environmentColumn({ optional: true }) },
      V.tables.plain('team', 'Owner team', (s) => s.consumer?.ownerTeamName),
      V.tables.time('delivered', 'Last delivery', (s) => s.consumer?.lastDeliveryAt),
      V.tables.plain('platform', 'Platform', (s) => platformOf(s.host) || ({ windows: 'Windows', linux: 'Linux' })[s.consumer?.agentPlatform]),
      V.tables.plain('agent', 'Agent version', (s) => s.agent?.version),
      V.tables.plain('mode', 'Agent may', (s) => s.host && ({ deliver: 'Deliver', inspect: 'Inspect only' })[s.host.mode]),
      V.tables.time('seen', 'Agent last reported', (s) => s.agent?.lastSeenAt),
      V.tables.time('identity', 'Agent identity ends', (s) => s.host?.not_after, 'Not known', { first: 'asc' }),
      { id: 'actions', label: data.selected ? 'Destination' : '', locked: true, fit: true, cell: (s) => html`<div class="row-actions">${rowActions(s, data)}</div>` },
    ],
  });

  views.systems = {
    detail: {
      title: 'System details', href,
      describe(s) {
        const compare = s.host?.state === 'pending' && manages() && agentWords(s.host);
        return { name: s.name, sub: typeOf(s), state: parts.state(s.status.level, stateOf(s)), end: tag(s.environment),
          next: compare ? confirmButton(s.host, 'primary') : s.next?.words && parts.next(s.next),
          facts: [['Address', s.address], ['Certificates', s.held.map(c => c.name).join(', ') || s.certificates],
            ['Until', until(s) ? date(until(s)) : ''], ['Owner team', s.consumer?.ownerTeamName],
            ['Agent version', s.agent?.version], ['Last contact', s.agent?.lastSeenAt && at(s.agent.lastSeenAt)]],
          actions: rowActions(s, V.current.data, true) };
      },
    },
    section: 'consumers', title: 'Systems', holdRefresh: ui.rowMenuOpen,
    async load({ certificate, at = '', sni = '' } = {}) {
      const { teams } = await V.teamAccess();
      const none = (key) => () => ({ [key]: [] }), all = !scoped() && !api.isSample();
      const [{ systems }, { consumers }, { certificates }, { hosts }, selected] = await Promise.all([
        load('systems'), scoped() && !teams.length ? { consumers: [] } : load('consumers'),
        load('certificates').catch(none('certificates')), all ? load('hosts').catch(none('hosts')) : { hosts: [] },
        certificate ? load('certificate', { id: certificate }) : null]);
      return { systems, consumers, certificates, hosts: hosts || [], teams, selected, at, sni };
    },
    render(data) {
      const { systems, consumers, certificates, hosts, teams, selected, at } = data;
      const held = new Map();
      for (const c of [...certificates].sort((a, b) => Date.parse(a.servedNotAfter || a.notAfter || 0) - Date.parse(b.servedNotAfter || b.notAfter || 0)))
        for (const s of c.systems || []) held.set(s.id, [...(held.get(s.id) || []), c]);
      const consumer = new Map(consumers.map((c) => [c.id, c])), host = new Map(hosts.map((h) => [h.id, h]));
      const rows = systems.map((s) => ({ ...s, held: held.get(s.id) || [], host: host.get(s.hostId), consumer: s.consumers.length === 1 ? consumer.get(s.consumers[0].id) : null }));
      for (const s of rows) s.next = nextOf(s, data);
      const may = manages(), add = selected ? may && linkButton('Set up another system…', '#secure?' + new URLSearchParams(taken(data)))
        : may ? linkButton('Add a certificate…', '#secure', 'primary')
        : teams.some((team) => team.access === 'manage') && linkButton('Add a system…', '#secure', 'primary');
      const more = may && rowMenu('systems-more', 'systems', '', html`${linkButton('Add a connection…', '#consumers/connections/new')}${linkButton('Install an agent…', '#hosts?show=downloads')}${linkButton('Old certificates', '#consumers/retention')}`);
      if (!systems.length) return html`${title('Systems')}
        <section class="panel">${empty('No system yet', 'A system is anything that uses a certificate: a firewall, a load balancer, a web server.', html`<div class="actions">${add}${may && linkButton('Install an agent…', '#hosts?show=downloads')}</div>`)}</section>`;
      return html`${title('Systems', '', html`${more}${add}`)}
        ${selected && html`<p class="notice">Choose the system that gets <a href="#certificates/${selected.id}"><strong>${selected.name}</strong></a>.${at && html` It was found at <strong class="break">${at}</strong>.`} <a href="#systems">Show all systems without choosing</a></p>`}
        <section class="panel systems compact-list" aria-label="All systems">${V.tables.list('system', rows, listSpec(data))}</section>`;
    },
  };

  // ---- one system: what is true ---------------------------------------------------------------
  /** The places whose address VERNIMP can look at now, also those of the other groups on this page. */
  const checkable = (data) => [data, ...(data.groups || [])].flatMap((c) => bindingsOf(c).filter((b) => checkLive(c, b)).map((b) => ({ id: c.id, bindingId: b.id })));
  const checkAll = (data, tone = '') => checkable(data).length > 0 && button('Check live', { action: 'check-system', tone });
  V.actions.register('check-system', async (el) => {
    const { data, token } = V.current, places = checkable(data);
    el.disabled = true;
    el.textContent = 'Checking…';
    const answers = await Promise.allSettled(places.map((place) => load('probeBinding', place)));
    if (token !== V.current.token) return;
    const failed = answers.find((a) => a.status === 'rejected')?.reason;
    const right = answers.filter((a) => a.value?.verified).length;
    ui.toast(failed ? V.forms.explain(failed) : right === places.length ? 'The check passed.' : `${right} of ${count(places.length, 'place', 'places')} passed the check.`, { tone: right === places.length ? 'success' : 'error', carry: true });
    V.app.reload();
  });
  const hostOf = (p) => String(p.endpoint || '').replace(/:\d+$/, '');
  const link = (certificate, more = '') => html`<a href="#certificates/${encodeURIComponent(certificate.id)}">${certificate.name}</a>${more}`;
  const ended = (p) => seenLive(p.seen) && Date.parse(p.servedNotAfter) <= ui.clock.now();
  const byEnd = (a, b) => (Date.parse(a.servedNotAfter) || Infinity) - (Date.parse(b.servedNotAfter) || Infinity);
  /**
   * The state of the page in a sentence, and how it is known. Its colour is the server's, as in the list. Only what was
   * seen live is said to be served. `bindings` add the name of each place. What asks for a person can be something else
   * than these places. Then that is the sentence (`named`), and what is served here follows it.
   */
  function truth(s, bindings = [], waitingKeys = []) {
    const known = new Map(bindings.map((b) => [b.id, b]));
    // Two places with the same name and address are told apart by what selects them on the system.
    const same = (p) => s.places.some((o) => o.bindingId !== p.bindingId && o.label === p.label && o.endpoint === p.endpoint);
    const selects = (p) => same(p) ? Object.entries(known.get(p.bindingId)?.params || {}).filter(([key, value]) => value && key !== 'password_secret_id' && !key.startsWith('option.')).map(([, value]) => value) : [];
    const all = s.places.map((p) => ({ ...p, name: [parts.placeName(p, known.get(p.bindingId)?.kind), ...selects(p)].join(', '), verdict: parts.verdict(p, s.status) }));
    const n = all.length, by = (...seen) => all.filter((p) => seen.includes(p.seen)).sort(byEnd);
    const where = (p) => [p.name, p.endpoint !== p.name && p.endpoint].filter(Boolean).join(', ');
    const seen = (p) => html`${where(p)}. Seen ${parts.moment(p.checkedAt)}.`;
    const right = by('right'), good = right.filter((p) => !p.verdict.refusal && !ended(p));
    const others = (some) => good.length > 0 && good.length + some.length === n && ` The other ${good.length === 1 ? 'place is' : `${good.length} places are`} right.`;
    // `why`: this sentence says itself why the page has its colour, always (true) or if one of these places has it too.
    const say = (says, proof, why = []) => {
      const { code, level } = s.status, itself = why === true || (!['leaked', 'ca_decides'].includes(code) && why.some((p) => p.verdict.level === level || code === 'not_seen'));
      const named = parts.needsYou(s.status) && !itself && (s.reason?.text || parts.STATES[code]);
      return { level, places: all, named: !!named, ...(named ? { says: named.replace(/[^.!?]$/, '$&.'), proof: html`${says} ${proof}` } : { says, proof }) };
    };
    if (!n && s.agent?.state === 'pending') return say('This computer is new and waits for confirmation.', 'Until then it gets no certificate and no key.', true);
    if (!n) return say(waitingKeys.length ? 'No place is set up for certificate delivery yet.' : 'VERNIMP manages no certificate here.', '');
    const over = all.filter(ended).sort(byEnd);
    if (over.length) return say(over.length === 1 ? `The certificate that is served here ended on ${date(over[0].servedNotAfter)}.` : `${over.length} certificates that are served here have ended.`, html`${seen(over[0])}${others(over)}`, true);
    const stopped = (p, some, why = some) => { // what was seen there is too old to say anything about now
      const silent = Date.parse(p.attemptedAt) > Date.parse(p.checkedAt), over = Date.parse(p.servedNotAfter) <= ui.clock.now();
      const what = p.servedVersion === p.currentVersion ? 'The right certificate' : p.servedVersion ? 'An older version' : 'Another certificate';
      return say(some.length > 1 ? `${some.length} of ${n} places have not been seen lately.` : `${what} was served on ${date(p.checkedAt)}${over ? `. It ended on ${date(p.servedNotAfter)}` : ''}. Now it is not known.`,
        html`${where(p)}. ${silent ? html`It did not answer the last check, ${parts.moment(p.attemptedAt)}.` : 'The last check is too old.'}${others(some)}`, why);
    };
    // An end that is the reason of the state is said before anything else that is wrong here.
    const cause = ending(s) && all.find((p) => p.bindingId === s.place?.bindingId);
    if (cause?.seen === 'stale') return stopped(cause, [cause], true);
    if (cause?.seen === 'right') return say(`The certificate that is served here ends on ${date(cause.servedNotAfter)}.`, seen(cause), true);
    if (s.status.code === 'revoked') return say('A certificate that is served here was revoked.', by('right', 'old', 'other')[0] && seen(by('right', 'old', 'other')[0]), true);
    const wrong = by('old', 'other');
    if (wrong.length) {
      const [p] = wrong, until = p.servedNotAfter ? `, until ${date(p.servedNotAfter)}` : '';
      return say(wrong.length > 1 ? `${wrong.length} of ${n} places do not serve the right certificate.` : p.seen === 'old' ? `${s.name} still serves an older version${until}.` : `Another certificate is served${until}.`, html`${seen(p)}${others(wrong)}`, wrong);
    }
    const doubtful = right.filter((p) => p.verdict.refusal);
    if (doubtful.length) return say('Clients can refuse the certificate that is served here.', html`${seen(doubtful[0])}${others(doubtful)}`, doubtful);
    if (right.length === n) return say(n === 1 ? `The right certificate is served, until ${date(right[0].servedNotAfter)}.` : `${n === 2 ? 'Both places' : `All ${n} places`} serve the right certificate. The first one ends on ${date(right[0].servedNotAfter)}.`,
      n === 1 ? seen(right[0]) : html`Last seen ${parts.moment(s.lastCheckedAt)}.`);
    const waiting = all.filter(parts.undelivered);
    if (waiting.length) return say(waiting.length > 1 ? `Nothing was delivered to ${waiting.length} of ${n} places yet.` : 'Nothing was delivered here yet.',
      html`${where(waiting[0])}.${waiting.every((p) => p.nextBy === 'vernimp') && ' VERNIMP delivers it by itself when no pause or delivery window holds it back.'}${others(waiting)}`, waiting);
    const stale = by('stale'), never = by('never'), cannot = by('cannot');
    if (stale.length) return stopped(stale[0], stale);
    if (never.length) return say(never.length > 1 ? `${never.length} of ${n} places have not been seen yet.` : 'It has not been seen yet what is served here.',
      html`${where(never[0])}. ${never[0].installedAt ? html`The certificate was installed ${parts.moment(never[0].installedAt)}.` : 'Nothing was delivered there yet.'}${others(never)}`, never);
    // Installed is only what the system itself reported.
    const installed = cannot.every((p) => p.installedAt);
    return say(!installed ? 'It cannot be seen live what is used here.' : cannot.length > 1 ? `${cannot.length} certificates are installed here. They cannot be seen live.` : 'The certificate is installed here. It cannot be seen live.',
      html`${where(cannot[0])}. ${cannot[0].installedAt && html`The system confirmed it ${parts.moment(cannot[0].installedAt)}.`}${others(cannot)}`);
  }

  // ---- one system: what to do -----------------------------------------------------------------
  const bindingsOf = (data) => data.bindings || [];
  const canDeliver = (data, b) => V.pieces.deliveryAccess('deploy', b.teamManaged ?? data.teamManaged).allowed && !api.isSample();
  const baseOf = (data, b) => ({ consumer: data.id, binding: b.id, deployment: model.bindingDelivery(b)?.id || '' });

  /** Why a certificate that ended was not renewed, and the button that does it. */
  function renewal(c) {
    const job = c.issueJob;
    if (Date.parse(c.servedNotAfter || c.notAfter) > ui.clock.now() && ['running', 'attempt', 'renew'].includes(c.next?.kind)) return { whole: true, control: '', note: html`Nothing to do. ${parts.planned(c.next)}.` };
    const unapproved = 'It was not renewed: nobody has approved that VERNIMP may renew it by itself.';
    const why = c.renewalSource === 'manual' ? 'You renew it by hand: a CA outside VERNIMP signs it.' : c.source ? 'Its own client renews it, not VERNIMP.'
      : c.paused ? 'It was not renewed, because its renewal is paused.' : c.renewalSource === 'held' ? 'It was not renewed: the account at the CA needs a repair.'
      : c.next?.kind === 'ca_decides' ? 'The administrator of the CA has to approve its renewal.'
      : c.approvalNeededBy ? unapproved : job && model.isParked(job) ? `The renewal stopped. ${job.cause?.summary || job.error || ''}`
      : ['queued', 'running'].includes(job?.state) ? 'It is being renewed now.'
      : 'It was not renewed.';
    const allowed = c.actions?.forceRenew?.allowed && !c.source && c.renewalSource !== 'manual' && c.versions?.length > 0;
    return { whole: true, control: allowed ? button('Renew now', { action: 'reissue-deliver', data: { id: c.id }, tone: 'primary' }) : linkButton('Open the certificate', '#certificates/' + encodeURIComponent(c.id), 'primary'),
      note: allowed || !c.actions?.forceRenew?.reason || c.source ? why : `${why} ${c.actions.forceRenew.reason}` };
  }

  /** What helps when clients can refuse the right certificate. Checking again only proves that it helped, so that button is quiet. */
  function accept(data, p, tone = 'primary') {
    const { code, short, why, helps } = p.verdict.refusal, b = bindingsOf(data).find((x) => x.id === p.bindingId), base = b && baseOf(data, b);
    const note = `${short}. ${why} ${helps}`;
    if (!b) return { whole: true, note, control: linkButton('Open the place', consumerHref(p.consumerId, { binding: p.bindingId }), tone) };
    const kind = data.manifest?.binding_kinds?.find((k) => k.kind === b.kind);
    const fix = code === 'incomplete' ? canDeliver(data, b) && !model.deliveryHold(data) && b.versions?.length > 0 && button('Deliver again…', { action: 'redeploy', data: base, tone })
      : code === 'untrusted' ? manages() && linkButton('Open the CA settings', '#settings/ca', tone)
      : code === 'name' && (V.systemParts.endpointAccess(data, b, kind)?.allowed ? button('Correct the name…', { action: 'edit-endpoints', data: base, tone })
        : repairs() && !data.systemManaged && button('Use another certificate…', { action: 'switch-binding', data: base, tone }));
    return { whole: true, note, control: fix };
  }

  // What removes a cause that has no repair dialog and no delivery that stopped: what to do in a sentence, and its button
  // where the console can do it. The key is the code of the cause or the condition of the alert. "Check live" is the main
  // button only where the answer itself is what is missing. Otherwise it stands beside the time of the last check.
  const page = (path, id) => `#${path}/${encodeURIComponent(id)}`;
  const connect = (data, label, action, more = {}) => data.profile && manages() && [label, { action, data: { id: data.profile.id, name: data.profile.name, ...more } }];
  const onHost = (data, label, action, more = {}) => data.host && manages() && [label, { action, data: { id: data.host.id, ...more } }];
  /**
   * The editor of the window that an alert is about, and nothing else: the one of the place it names, if that has its own,
   * or else the one of the system. A place of another group is opened first. One that is gone needs a fresh page.
   */
  const REFRESH = ['Refresh', { action: 'reload-view' }];
  function windowOf(data, { consumerId, bindingId, certificateId } = {}) {
    if (!data.id || !consumerId || !manages()) return null;
    const group = [data, ...(data.groups || [])].find((c) => c.id === consumerId), named = bindingId || certificateId;
    if (!group) return ['Open the system', consumerHref(consumerId, bindingId && { binding: bindingId })];
    const place = named && bindingsOf(group).find((b) => bindingId ? b.id === bindingId : b.certificateId === certificateId);
    if (named && !place) return REFRESH;
    if (group.id !== data.id) return [`Open ${group.name}`, consumerHref(group.id, place && { binding: place.id })];
    if (data.systemManaged) return null;
    return ['Change the maintenance window…', { action: 'delivery-window', data: { id: data.id, ...(place && (certificateId || place.deliveryWindow) && { place: place.id }) } }];
  }
  /** Whose deliveries an invalid window of the system holds: not those of the places with their own. */
  function invalidWindow(data, why) {
    if (why.certificateId) return 'The own window of this certificate cannot be used. Nothing of it is delivered here by itself until the window is correct.';
    const group = [data, ...(data.groups || [])].find((c) => c.id === why.consumerId) || {}, places = bindingsOf(group), own = places.filter((b) => b.deliveryWindow).length;
    return (group.id && group.id !== data.id ? `This is the window of ${group.name}. ` : '') + (!own ? 'Nothing is delivered by itself until the window is correct.' : own === places.length ? 'Every place here has a window of its own, so this holds none of them now. A new place follows this window.'
      : 'The places that follow this window get nothing by themselves until it is correct. Those with a window of their own are not affected.');
  }
  const REPAIRS = {
    device_identity: (d) => ['If the device was replaced, connect the new one here. If the address is wrong, correct it here.', connect(d, 'This is the replacement…', 'change-management-address')],
    connection_certificate_expiry: (d) => ['Prepare a new certificate for the sign-in, register it on the system, then activate it.', manages() && d.system.connectionId && ['Open the sign-in certificate', page('consumers/connections', d.system.connectionId)]],
    connection_certificate_registration_unconfirmed: (d) => ['Check on the system that its new sign-in certificate is registered. Then test the connection.', connect(d, 'Test connection…', 'test-connection', { device: 'yes' })],
    restored: () => ['', ui.settingOpen('backup') && ['Review the restore', '#settings/backup']],
    not_contacted_since_restore: (d) => ['Finish the review of the restore. Then test the connection.', connect(d, 'Test connection…', 'test-connection', { device: 'yes' })],
    host_identity_expiring: () => ['Check on the computer that the agent service runs and reaches this server. The agent then renews its identity by itself.'],
    host_inspect_only: (d) => ['The agent may only inspect. Nothing is delivered until you allow it.', onHost(d, 'Allow delivery…', 'host-mode', { mode: 'deliver' })],
    agent_update_retries_exhausted: (d) => ['Read the last result under “The agent on this computer”, correct it, then update again.', d.host && updatable(d.host) && onHost(d, V.hostInspection.updateAgentLabel(d.host), 'update-host-agent')],
    // The alert says which period it is about. The system can have others.
    delivery_window_expiry: (d, p, b, why) => {
      const open = p && ['Open the certificate', page('certificates', p.certificate.id)];
      return why.blackout ? [Date.parse(why.startsAt) > ui.clock.now() ? html`Renew the certificate in time for a delivery before the blackout period “${why.blackout}” starts, ${ui.when(why.startsAt)}.`
        : `During the blackout period “${why.blackout}” nothing new is delivered by itself. Renew the certificate if needed, then choose Deliver now.`, open]
        : ['A certificate ends before the window opens again. Change the window, or deliver now.', windowOf(d, why)];
    },
    // The window can be the own one of a certificate here. It is changed at one of its places.
    delivery_window_invalid: (d, p, b, why) => [invalidWindow(d, why), windowOf(d, why)],
    live_stale: () => ['Check that the system can be reached. Then connect to it to see what it serves.', 'check'],
    not_serving: (d, p) => p?.seen === 'other' || p?.seen === 'old' ? ['Somebody changed it on the system, or another system answers at this address.', 'deliver']
      : ['Check on the system that the service runs and answers at this address. Then check live.'],
    live_expiring: (d, p, b) => b && p && p.servedVersion !== p.currentVersion ? ['A newer version is ready. Deliver it.', 'deliver'] : ['The certificate was not renewed in time. Its page says why.', p && ['Open the certificate', page('certificates', p.certificate.id)]],
  };
  Object.assign(REPAIRS, { device_identity_changed: REPAIRS.device_identity });
  /** What an alert is about. The row has the evidence of its first cause. For another one the condition says what it names. */
  function evidenceOf(code, incident) {
    if (incident.cause?.code === code) return incident.cause.evidence || {};
    const alert = incident.alerts.find((a) => a.condition.split(':')[0] === code), named = alert?.condition.slice(code.length + 1);
    if (alert?.objectType !== 'consumer') return {};
    return { consumerId: alert.objectId, ...(named && { [code === 'delivery_window_invalid' ? 'certificateId' : 'bindingId']: named }) };
  }
  function repairFor(code, incident, data, tone) {
    const ids = new Set(incident.certificates.map((c) => c.id)), about = data.places.filter((p) => ids.has(p.certificate.id));
    if (['chain_problem', 'name_mismatch'].includes(code)) { const p = about.find((x) => x.verdict.refusal); return p && accept(data, p, tone); }
    if (!Object.hasOwn(REPAIRS, code)) return null;
    const why = evidenceOf(code, incident);
    // The alert can name its place. Another one of the same certificate is not the one to repair.
    const p = why.bindingId ? data.places.find((x) => x.bindingId === why.bindingId) : about.find((x) => x.seen !== 'right') || about[0], b = p && bindingsOf(data).find((x) => x.id === p.bindingId);
    // It is renewed already: the new version can go out from here.
    if (code === 'delivery_window_expiry' && b && model.nextStep(b, data).waits) return placeNext(data, b, tone);
    const [note, does] = REPAIRS[code](data, p, b, why);
    const control = !does ? '' : does === 'check' ? checkAll(data, tone)
      : does === 'deliver' ? b && canDeliver(data, b) && !model.deliveryHold(data) && b.versions?.length > 0 && button('Deliver the right one…', { action: 'redeploy', data: baseOf(data, b), tone })
      : typeof does[1] === 'string' ? linkButton(does[0], does[1], tone) : button(does[0], { ...does[1], tone });
    return { note, control: control || '' };
  }

  // A first delivery has a review of its own. A standing approval is about the renewals after it.
  const firstDelivery = (incident) => incident.cause?.code === 'approval_missing' && !!incident.cause.evidence?.first;
  const toApprove = (incident) => incident.id.endsWith(':approval') && incident.certificates.length === 1 && !firstDelivery(incident);
  /** The one place that chooses a repair. `note` is what the repair asks for, where that is not the step of the server; with `whole` it also says what is wrong. */
  function repairOf(incident, data, tone = 'primary') {
    const as = (control, note = '') => ({ control, note });
    const jobs = new Set(incident.jobs.map((j) => j.id));
    const outside = V.hostCertificates?.ofIncident(incident);
    if (outside) return { control: V.hostCertificates.alertButtons(outside, tone), more: V.hostCertificates.alertExtra(outside) };
    // The same repair as on the overview, in the same words.
    const repair = (label) => button(label, { action: 'open-repair', data: { incident: incident.id, name: incident.object.name }, tone });
    const broken = V.repair.of(incident.cause, incident.object), fix = V.repairDialog && repairs() && V.repair.step(incident.cause, incident.object);
    if (fix) return as(repair(fix.label), fix.text);
    if (broken && !repairs()) return as('', V.repair.ask(broken));
    if (data.renewal && !jobs.size && (incident.page || '').includes(data.renewal.id)) return renewal(data.renewal);
    if (repairs() && firstDelivery(incident)) {
      const step = V.causes.nextOf(incident.cause, {});
      return as(step?.action && button(step.label, { action: step.action, data: step.data, tone }), step?.text);
    }
    if (repairs() && toApprove(incident))
      return as(jobs.size ? V.repairDialog && repair('Approve renewal…') : button('Approve renewal…', { action: 'standing-approval', data: { id: incident.certificates[0].id }, tone }));
    const agent = aboutAgent(incident) && agentStep(data, tone);
    if (agent) return agent;
    if (data.renewal?.issueJob && jobs.has(data.renewal.issueJob.id)) return renewal(data.renewal);
    for (const b of bindingsOf(data)) {
      const d = model.bindingDelivery(b);
      if (!d || !jobs.has(d.jobId)) continue;
      const fix = V.repair.delivery(d, data);
      if (fix) return as(V.repair.control(fix, tone), fix.note);
      const next = placeNext(data, b, tone);
      if (next.control) return as(next.control, next.note);
    }
    for (const code of [incident.cause?.code, ...incident.alerts.map((a) => a.condition.split(':')[0])]) {
      const known = code && repairFor(code, incident, data, tone);
      if (known) return known;
    }
    const away = incident.page && '#' + incident.page;
    const here = away && [data.system.id, data.system.hostId, data.id, data.profile?.id].filter(Boolean).some((id) => away.includes('/' + id));
    if (away && !here && incident.page !== 'alerts') return as(linkButton('Open ' + (incident.pageName || 'the repair'), away, tone));
    return as(here ? '' : linkButton('Open the alert', '#alerts', tone));
  }
  const replaceCredential = ({ profile: p, adapter }) => button('Replace credential…', { action: 'replace-connection', data: { id: p.id, name: p.name, format: adapter?.connection ? 'json' : 'token' } });

  // While VERNIMP tries again by itself, nothing on the page may say what happens "if nobody acts".
  // One cause can have stopped several deliveries, so the time says which of them (`of`) it belongs to.
  function goesOn(at, of) {
    const which = of && ` for ${of.certificate.name}${of.system ? ` on ${of.system.name}` : ''}`;
    return at && html`<p class="muted">${Date.parse(at) > ui.clock.now() ? html`VERNIMP tries again by itself ${parts.moment(at)}${which}.` : `The next attempt${which || ''} is due.`}</p>`;
  }
  /** The next step at one place, if there is one. `at` is when VERNIMP tries again by itself. */
  function placeNext(data, b, tone = 'primary') {
    const next = model.nextStep(b, data), hold = model.deliveryHold(data), d = model.bindingDelivery(b), base = baseOf(data, b);
    const as = (note, control = '') => ({ note, control });
    const what = html`${b.certificateName}${next.version ? `, version ${next.version},` : ''}`;
    if (hold && ['deliver', 'retry'].includes(next.kind) && next.primary)
      return as(`${hold.host.hostname} may only be inspected. No certificate gets there until you allow it.`, repairs() && button('Allow delivery…', { action: 'host-mode', data: { id: hold.host.id, mode: 'deliver' }, tone }));
    // A requested first delivery: it starts by itself, or something has to be resumed first.
    if (b.waiting && ['wait', 'review'].includes(next.kind)) return as(next.note, next.href && linkButton(next.label, next.href, tone));
    if (next.kind === 'secure') return as(next.note, (repairs() || data.teamManaged) && button(next.label, { action: 'secure-place', data: { consumer: data.id, certificate: b.certificateId }, tone }));
    if (next.waits) return { ...as(html`${b.certificateName}: ${next.note}`, canDeliver(data, b) && !hold && button(next.label, { action: 'deliver', data: { ...base, version: next.version }, tone: next.primary ? tone : '' })), held: true };
    if (!canDeliver(data, b)) return as('');
    if (next.kind === 'deliver' && b.redelivery?.state === 'scheduled')
      return { ...as(`${V.causes.nextOf(d.failure, { consumerHref: consumerHref(data.id) })?.text || 'Correct the cause on the system.'} You need not wait for the next attempt.`,
        button(next.label.replace(/…?$/, '…'), { action: 'deliver', data: { ...base, version: next.version }, tone })), at: b.redelivery.nextAttemptAt };
    if (next.kind === 'deliver' && next.primary) return as(b.switchPending ? 'The certificate was switched. The new one waits until you deliver it.' : b.approvalNeeded ? html`${what} is ready. Its delivery waits for an approval.`
      : b.redelivery || model.ruleOf(data, b).deliveriesHeld ? next.note : b.notOnNewDevice ? `${parts.placeName(b, b.kind)} is not on the new device. Set it up there, then choose Deliver. Or remove the place.` : html`${what} is ready and not delivered here yet.`, button(b.approvalNeeded ? 'Approve and deliver…' : next.label.replace(/…?$/, '…'), { action: 'deliver', data: { ...base, version: next.version }, tone }));
    if (next.kind === 'retry') return as(html`The delivery stopped. ${model.whyText(d)} ${model.heldText(model.ruleOf(data, b))}`, button(next.label, { action: 'retry-delivery', data: base, tone }));
    if (next.kind === 'probe') return as('The certificate was delivered, but the check afterwards got no answer.', checkLive(data, b, { primary: !!tone }));
    if (next.kind === 'setup') return as(next.note, V.firstSetup.control(data, b, !!tone));
    if (next.kind === 'recover' && next.again) {
      const step = V.causes.nextOf(d.failure, { again: true, consumerHref: consumerHref(data.id), host: data.worker && { href: href(data.worker.id), hostname: data.worker.hostname } });
      return as(html`${step?.text || 'Repair the cause on the system.'} ${step?.after || 'Then check again.'}${step?.keep && ` ${step.keep}`}`, html`${linkButton('Open the delivery', '#deployments/' + encodeURIComponent(d.id))}${button('Check again', { action: 'retry-delivery', data: { ...base, again: 'yes' }, tone })}`);
    }
    if (['recover', 'review'].includes(next.kind) && d && model.isParked(d)) return as('The delivery stopped and needs a decision.', linkButton('Open the delivery', '#deployments/' + encodeURIComponent(d.id), tone));
    return as('');
  }

  /** The manager of a team gets there through the connection that the team may use. */
  const teamAdd = (data, label, tone) => data.teamManaged && data.teamConnection &&
    linkButton(label, V.secure.href(data.teamConnection, { consumer: data.id, team: data.ownerTeamId }), tone);
  /** The console itself has its own form: which certificate it serves for which of its names. */
  const ownPlace = (data, label, tone) => data.id && !data.platformAdminNeeded && linkButton(label, `${consumerHref(data.id)}/bind`, tone);

  function whatToDo(all, said) {
    const data = { ...all, places: said.places }, s = data.system;
    const row = (text, control, more) => html`<div class="system-repair"><div>${text}</div>${control && html`<div class="actions">${control}</div>`}</div>${more}`;
    const look = unsure(s) && checkAll(data, 'primary');
    // A certificate can determine the headline independently of incident order.
    const conditions = { leaked: ['leaked_key'], revoked: ['revoked_in_use', 'adcs_request_revoked'] }[s.status.code];
    const first = !look && (conditions ? s.incidents.find((i) => conditions.includes(i.cause?.code)
      || i.alerts.some((a) => conditions.includes(a.condition.split(':')[0]))) : s.incidents[0]);
    const others = s.incidents.filter((i) => i !== first);
    const rest = (agent) => (others.length > 0 || agent) && html`<ul class="work-rows system-others">${others.map((i) => parts.workRow({ level: i.level, title: i.title, text: i.summary !== i.title && ui.localTimes(i.summary), action: repairOf(i, data, '').control }))}
      ${agent && parts.workRow({ level: 'amber', title: agentState(data.host).words, text: agent.note, action: agent.control })}</ul>`;
    if (look) return row(html`<p>Connect to it now to see what it serves.</p>`, look, rest());
    if (s.incidents.length) {
      // What the agent waits for is not hidden behind something else that is open here.
      const agent = !s.incidents.some(aboutAgent) && agentStep(data, '');
      if (!first) return rest(agent);
      const repair = repairOf(first, data), step = repair.note || first.nextStep;
      return row(html`${s.reason && !said.named && html`<p><strong>${s.reason.text}</strong></p>`}${!repair.whole && html`<p>${ui.localTimes(first.summary) || first.title}</p>`}${step && step !== first.summary && html`<p class="${!repair.whole && 'muted'}">${step}</p>`}
        ${goesOn(first.nextAttemptAt, first.nextAttemptOf)}${repair.more}`, repair.control, rest(agent));
    }
    const agent = agentStep(data);
    if (agent) return row(html`<p>${agent.note}</p>`, agent.control);
    if (data.renewal) { const { note, control } = renewal(data.renewal); return row(html`<p>${note}</p>`, control); }
    if (data.profile?.status === 'credential_rejected') {
      const cause = { code: 'credential_rejected', evidence: { connectionProfileId: data.profile.id, connectionProfile: data.profile.name } }, fix = V.repair.step(cause);
      return row(html`<p>The system rejected the stored credential.</p><p class="muted">${fix ? fix.text : V.repair.ask(V.repair.of(cause))}</p>`, fix && button(fix.label, { action: fix.action, data: fix.data, tone: 'primary' }));
    }
    if (s.paused && data.id) return row(html`<p>Deliveries are paused. New versions do not get here until you resume them.</p>`, mayPause(data) && button('Resume deliveries', { action: 'pause-consumer', data: { id: data.id, paused: 'false' }, tone: 'primary' }));
    if (!s.places.length && s.via === 'this_server') return manages() && html`<div class="actions">${ownPlace(data, 'Choose a certificate…', 'primary')}</div>`;
    const add = s.places.length ? '' : securable(s) ? linkButton('Add a certificate…', V.secure.href(s.connectionId), 'primary') : teamAdd(data, 'Add a certificate…', 'primary');
    if (!s.places.length) return add && html`<div class="actions">${add}</div>`;
    // Nothing failed. The first place that needs a step says it here; the open one goes first.
    const order = [...bindingsOf(data)].sort((a, b) => (b.id === data.binding) - (a.id === data.binding));
    // What VERNIMP delivers by itself comes before a place that waits for a person, and asks for nothing.
    const waits = order.map((b) => { const x = placeNext(data, b); return (b.waiting || x.held) && x; }).find((x) => x && x.note && !x.control)?.note;
    for (const b of order) {
      const { note, control, at } = placeNext(data, b, waits ? '' : 'primary');
      if (control) return row(html`${waits && html`<p>${waits}</p>`}<p class="${waits && 'muted'}">${note}</p>${goesOn(at)}`, control);
    }
    if (waits) return row(html`<p>${waits}</p>`);
    const wrong = order.find((b) => s.places.some((p) => p.bindingId === b.id && ['old', 'other'].includes(p.seen)));
    if (wrong && canDeliver(data, wrong)) return row(html`<p>Somebody changed it on the system, or another system answers at this address.</p>`, button('Deliver the right one…', { action: 'redeploy', data: baseOf(data, wrong), tone: 'primary' }));
    const refused = said.places.find((p) => p.verdict.refusal);
    if (refused) { const { note, control } = accept(data, refused); return row(html`<p>${note}</p>`, control); }
    const check = s.places.some((p) => ['stale', 'never'].includes(p.seen)) && checkAll(data, 'primary');
    return check ? row(html`<p>Connect to it now to see what it serves.</p>`, check) : '';
  }
  const mayPause = (data) => !!data.id && !api.isSample() && !data.platformAdminNeeded && !data.systemManaged && data.system.consumers.length === 1 && (may('manage') || data.teamManaged);

  // ---- one system: its places -----------------------------------------------------------------
  const details = (rows) => html`<dl class="definition">${rows.filter(([, value]) => value).map(([name, value]) => html`<div><dt>${name}</dt><dd>${value}</dd></div>`)}</dl>`;
  const technical = (key, body) => parts.fold(key, 'Technical details', '', body);

  function placesPart(data, params, said) {
    const s = data.system, open = params.binding;
    if (!s.places.length && !open) return '';
    const known = new Map(bindingsOf(data).map((b) => [b.id, b]));
    const add = manages() && s.via === 'this_server' ? ownPlace(data, 'Add another place…', '') : manages() && s.connectionId ? linkButton('Add another place…', V.secure.href(s.connectionId))
      : teamAdd(data, 'Add another place…');
    const shared = s.consumers.length > 1;
    const nameOf = (p) => shared ? `${s.consumers.find((c) => c.id === p.consumerId)?.name || ''}: ${p.name}` : p.name;
    const rows = said.places.map((p) => ({ ...p, endpoint: [p.certificate.name, p.endpoint].filter(Boolean).join(', ') }));
    // The places of another consumer behind the same system open with its own data.
    const details = new Map(said.places.filter((p) => known.has(p.bindingId)).map((p) => [p.bindingId, placeDetails(data, p, known.get(p.bindingId), { ...params, binding: p.bindingId === open ? open : '' })]));
    const from = (key) => (p) => details.get(p.bindingId)?.[key];
    return html`${open && !known.has(open) && html`<p class="notice">This place is no longer managed here.</p>`}
      ${ui.panel('Certificates here', html`${parts.places(rows, { caption: `Certificates on ${s.name}`, name: nameOf, status: s.status, open: (p) => p.bindingId === open,
        body: from('body'), menu: from('menu'), href: (p) => consumerHref(p.consumerId, { binding: p.bindingId }) })}
        ${data.id && V.systemParts.sharedNotice(data, false)}`, { actions: add, id: 'system-places', flush: true })}`;
  }

  /** What is served at one address: the certificate, the three checks, and where and when it was seen. */
  function servedAt(p, status) {
    const version = p.servedVersion ? `Version ${p.servedVersion}` : 'A certificate that VERNIMP does not know', { level, words } = p.verdict;
    if (seenLive(p.seen)) return html`${version}, ${ended(p) ? 'ended' : 'until'} ${date(p.servedNotAfter)}
      <ul class="place-checks">${parts.checks(p, status).map(([shape, text]) => html`<li>${parts.state(shape, text)}</li>`)}</ul>
      <p class="muted">${p.endpoint}, seen ${parts.moment(p.checkedAt)}</p>`;
    return html`${parts.state(level, words)}
      ${p.seen === 'cannot' ? html`<p class="muted">VERNIMP reads this place through the system. It cannot see from outside what is served.</p>`
        : p.error && html`<p>No answer ${parts.moment(p.attemptedAt)}: ${p.error}</p>`}
      ${p.checkedAt && html`<p class="muted">${version} was seen ${parts.moment(p.checkedAt)}.</p>`}`;
  }

  /** One place: everything about it in one look (`body`), what should be served, what is with its three checks, and since when; and its `menu`. */
  function placeDetails(data, p, b, params) {
    const d = model.bindingDelivery(b), newest = b.versions?.[0], place = model.placeOf(d, b.id);
    const kind = data.manifest?.binding_kinds?.find((k) => k.kind === b.kind);
    const open = d && (model.isActive(d) || model.isParked(d));
    const told = data.system.incidents.some((i) => i.jobs.some((j) => j.id === d?.jobId));
    const since = p.installedAt && (p.seen === 'cannot' || p.seen === 'never' || p.installedVersion === p.servedVersion) ? p.installedAt : p.seen === 'right' && d?.state === 'succeeded' && d.versionNumber === p.servedVersion ? d.verifiedAt || d.boundAt : '';
    const hold = model.deliveryHold(data), next = model.nextStep(b, data);
    // The expected state before a first setup is no failure: it waits for that setup.
    const waiting = next.kind === 'setup' && !!next.waiting;
    const setup = data.worker?.supportsBindingInitialization === false && V.firstSetup.supported(data, b) && V.firstSetup.relevant(b, params)
      ? html`<p class="notice"><a href="#hosts/${encodeURIComponent(data.worker.id)}">Update the agent</a> to check LDAPS setup here.</p>` : V.firstSetup.section(data, b, params, { next });
    return { menu: placeMenu(data, p, b, { d, kind, hold, next }), body: html`${b.placeProblem && V.causes.block(b.placeProblem, { key: b.id + '-place', tone: 'error' })}${b.unresolvedImport && V.causes.block(b.unresolvedImport, { key: b.id })}
      ${hold && V.systemParts.inspectOnlyNotice(data, hold, { checkFirst: next.kind === 'setup' })}
      ${details([
        ['Should be served', html`${link(p.certificate)}<small>${[p.currentVersion ? `Version ${p.currentVersion}` : 'Not issued yet', newest?.notAfter && `until ${date(newest.notAfter)}`].filter(Boolean).join(', ')}</small>`],
        ['Is served', servedAt(p, data.system.status)],
        ['Since', since && at(since)],
        ['Maintenance window', placeWindowWords(data, b)],
        ['Last delivery', d && !open && html`${d.state === 'succeeded' ? html`Version ${d.versionNumber} ${d.mode === 'import' ? 'was copied to the system, but not selected' : 'was delivered'} ${parts.moment(d.verifiedAt || d.boundAt || d.updatedAt)}.` : html`Version ${d.versionNumber}: ${model.deliveryLabel(d, place)[1].replace(/^./, (c) => c.toLowerCase())}, ${parts.moment(d.updatedAt)}.`} <a href="#deployments/${encodeURIComponent(d.id)}">What happened</a>`],
      ])}
      ${open && html`<h3>${model.isActive(d) ? 'Delivery in progress' : waiting ? 'Delivery that waits' : 'Delivery that stopped'}: version ${d.versionNumber}</h3>
        ${V.pieces.deliveryBody(d, { place, binding: b, repair: true, prominent: false, versions: b.versions, endpoints: [], cause: !told && !b.unresolvedImport && !waiting, waiting, worker: data.worker, propagation: data.manifest?.capabilities.verification_propagation_delay_ns, job: data.jobs?.find((j) => j.id === d.jobId) })}
        <p><a href="#deployments/${encodeURIComponent(d.id)}">Open the delivery</a></p>`}
      ${setup}
      ${technical(`technical-${b.id}`, placeFacts(p, b, d, kind, data.worker))}` };
  }

  const PROBES = { tls: 'Direct TLS', smtp_starttls: 'SMTP STARTTLS', postgresql_starttls: 'PostgreSQL', ftp_starttls: 'FTP with TLS', zabbix_tls: 'Zabbix TLS' };
  function placeFacts(p, b, d, kind, worker) {
    const leaf = (fp, e, none) => ui.leafIdentity(fp, b.versions, e, worker, none, d);
    const issuer = ui.issuers((b.endpoints || []).map((e) => e.servedIssuer));
    const options = kind?.options || [], utc = (iso) => iso && html`<small>${ui.utcText(iso)}</small>`;
    return details([
      ['Place on the system', html`${p.label}<small><code>${b.kind}</code></small>${Object.entries(b.params || {}).filter(([key]) => key !== 'password_secret_id' && !options.some((o) => o.name === key)).map(([key, value]) => html`<small class="break">${key}: ${value}</small>`)}`],
      ...options.map((o) => [o.label, PROBES[b.params?.[o.name] ?? o.default] ?? b.params?.[o.name] ?? o.default]),
      ['Should be served', b.versions?.[0]?.fingerprint && leaf(b.versions[0].fingerprint, b.endpoints?.[0])],
      ...(b.endpoints || []).flatMap((e) => [
        [`Served at ${model.addressOf(e)}`, html`${e.sni && html`<small>Server name ${e.sni}</small>`}${leaf(e.servedFingerprint, e, 'Nothing seen')}${e.servedIssuer && html`<small>Issued by ${issuer(e.servedIssuer)}</small>`}${utc(e.checkedAt)}`],
        ['Selected on the system', e.configuredFingerprint && html`${leaf(e.configuredFingerprint, e)}${utc(e.configuredReadAt)}`],
      ]),
      ['Addresses that are not checked', b.inactiveEndpoints?.length > 0 && b.inactiveEndpoints.map((e) => html`<small class="break">${model.addressOf(e)}${e.sni && `, server name ${e.sni}`}</small>`)],
      ['Delivery ID', d && parts.copy(d.id, 'delivery ID')], ['Place ID', parts.copy(b.id, 'place ID')],
    ]);
  }

  /** The window that decides when deliveries start at a place: its own, or the one of its system. */
  function placeWindowWords(data, b) {
    const own = b.deliveryWindow, system = data.deliveryWindow;
    if (own) return html`${V.systemParts.windowSummary(own).replace(/^./, (c) => c.toUpperCase())}<small>Its own window, instead of the system’s.${own.days !== 'off' && own.state !== 'invalid' ? ` ${V.systemParts.windowState(model.ruleOf(data, b))}` : ''}</small>`;
    return html`Same as the system<small>${system ? V.systemParts.windowSummary(system).replace(/^./, (c) => c.toUpperCase()) + '.' + (model.stuckWindow(data) && system.state !== 'invalid' ? ` ${V.systemParts.windowState(data)}` : '') : 'No time restriction.'}</small>`;
  }

  /** What else can be done at a place. What is impossible now is left out; what a person would look for says why. */
  function placeMenu(data, p, b, { d, kind, hold, next }) {
    const base = baseOf(data, b), able = canDeliver(data, b) && b.versions?.length > 0 && next.kind !== 'setup', caps = data.manifest?.capabilities || {};
    const act = (label, action, more = {}, tone = '') => button(label, { action, data: { ...base, ...more }, tone });
    const address = V.systemParts.endpointAccess(data, b, kind);
    const items = [
      checkLive(data, b),
      able && !hold && next.kind === 'deliver' && act(next.label.replace(/…?$/, '…'), 'deliver', { version: next.version }),
      able && !hold && ['retry', 'probe'].includes(next.kind) && model.isParked(d) && act(model.ruleOf(data, b).deliveriesHeld ? 'Deliver now…' : 'Retry delivery', 'retry-delivery'),
      able && caps.supports_dry_run !== false && act('Preview a delivery…', 'preview'),
      able && !hold && d && act('Deliver a version again…', 'redeploy'),
      able && !caps.async_external_actor && !data.manifest?.connection && V.pieces.deliveryAccess('import', b.teamManaged ?? data.teamManaged).allowed && act('Copy to the system only…', 'import'),
      d && b.rollback?.allowed && act('Roll back…', 'rollback'),
      manages() && !data.systemManaged && !model.isStore(kind || { kind: b.kind }) && act('Use another certificate…', 'switch-binding'),
      address?.allowed && act('Change the address to check…', 'edit-endpoints'),
      data.id && manages() && !data.systemManaged && !api.isSample() && data.system.via !== 'this_server' && button('Change the maintenance window…', { action: 'delivery-window', data: { id: data.id, place: b.id } }),
      V.systemParts.mayRemove(data, b) && !data.systemManaged && act('Remove this place…', 'remove-binding'),
      canDeliver(data, b) && d && !b.rollback?.allowed && b.rollback?.reason && html`<p class="hint">Going back is not possible. ${b.rollback.reason}</p>`,
      address && !address.allowed && html`<p class="hint">${address.reason}</p>`,
    ].filter(Boolean);
    return items.length > 0 && parts.rowMore(`place-more-${b.id}`, p.name, items);
  }

  // ---- one system: how VERNIMP reaches it -----------------------------------------------------
  function accessWords({ system: s, profile: p, adapter, host }) {
    if (s.via === 'this_server') return 'this server';
    if (host) return host.state === 'pending' ? 'not confirmed yet' : works(host) ? html`last contact ${parts.moment(host.last_seen)}` : agentState(host).words.replace(/^./, (c) => c.toLowerCase());
    return p ? V.connections.status(p, adapter, host)[1].replace(/^./, (c) => c.toLowerCase()) : '';
  }
  function devicePart(data, params) {
    const { profile: p, adapter, id } = data, note = params.reviewRemoval && !id;
    if (data.system.via === 'this_server') return html`<p>This server is managed by VERNIMP itself.</p>`;
    // A connection that signs in with its own certificate has its own page parts: the certificate and its replacement.
    if (V.connections.ownCredential(adapter, p.config)) return views.connection.render(data.parts.connection);
    const [tone, words] = V.connections.status(p, adapter), own = manages(), device = !adapter?.connection, base = `#consumers/connections/${encodeURIComponent(p.id)}`;
    const act = (label, action, more = {}) => button(label, { action, data: { id: p.id, name: p.name, ...more } });
    const token = adapter?.binding_kinds?.some((k) => k.listed), trust = p.pins?.length ? count(p.pins.length, 'pinned key', 'pinned keys') : 'a CA certificate';
    const test = own && p.status === 'ok' && act('Test connection…', 'test-connection', { device: 'yes' });
    const menu = own && rowMenu('access-more', p.name, '', [
      p.status === 'credential_rejected' && act('Test the stored credential again…', 'test-connection', { stored: 'yes' }),
      replaceCredential(data),
      device && test && adapter?.capabilities.reports_credential_expiry && act(token ? 'Read when the token ends…' : 'Read when certificate and token end…', 'read-connection-expiry', { token: token ? 'only' : '' }),
      device && linkButton(p.pins?.length ? 'Pinned keys…' : 'CA certificate…', base + '/pins'),
      linkButton('Change name or environment…', base + '/edit'),
      device && p.deviceIdentity && act('Change port…', 'replace-connection', { format: 'token', port: p.port, host: p.host }),
      device && button(p.deviceIdentity ? 'Change address or device…' : 'Change address…', { action: 'change-management-address', data: { id: p.id } }),
      id && button('Move to another connection…', { action: 'move-consumer', data: { id } }),
    ].filter(Boolean));
    return html`${note && html`<p role="status">Nothing uses this connection. Remove it under “Settings and removal”.</p>`}${V.connections.stopped(p)}
      <div class="system-access">${details([
        ['State', parts.toned([tone, words])],
        ['Address', V.connections.address(p, adapter)],
        ['Identity', p.notContactedSinceRestore ? 'Not known since the restore' : p.deviceIdentity ? html`<code class="break">${p.deviceIdentity.replace(/^[a-z0-9_-]+:/, '')}</code><small>If another device answers, VERNIMP writes nothing.</small>` : 'Recorded at the first contact'],
        ['Signs in with', html`${adapter?.sign_in?.credential || 'Stored credential'}${V.stores.place(p)}${device && html`<small>The system is recognized by ${trust}.</small>`}`],
      ])}<div class="actions">${test}${menu}</div></div>
      ${p.statusDetail && technical('access-technical', html`<p class="break">${p.statusDetail}</p>`)}`;
  }

  // ---- the agent of a computer ----------------------------------------------------------------
  const adopts = (h) => h.enrollmentMethod === 'adoption';
  const needsCode = (h) => h.state === 'pending' && adopts(h) && (h.adoptionDisabled || (h.unassigned && h.unassignedAdoptionDisabled));
  const confirmButton = (h, tone = '') => needsCode(h)
    ? html`<span class="muted">Needs a code: requests without one are off.</span> ${button('Reject…', { action: 'reject-host', data: { id: h.id } })}`
    : button(html`Compare and confirm…<span class="visually-hidden"> ${h.hostname}</span>`, { action: adopts(h) ? 'adopt-host' : 'review-host', data: { id: h.id }, tone });
  const resumeButton = (h, alerts, tone = '') => {
    const restoring = !!V.backup?.restoreIsOpen(alerts);
    return button(html`Compare and resume…<span class="visually-hidden"> ${h.hostname}</span>`, { action: 'reinstate-host', data: { id: h.id }, tone, allowed: !restoring, reason: restoring ? 'Finish the review of the restore first.' : '' });
  };
  // The server names the one thing that is wrong first (`trouble`).
  const NO_CONTACT = 'Cannot connect';
  const TROUBLE = { copied: ['amber', 'Its key is used twice'], restore: ['amber', 'Paused after a restore'], clock: ['amber', 'Its clock is wrong'], silent: ['amber', 'Silent'],
    setup: ['red', NO_CONTACT], reinstate: ['red', NO_CONTACT], returns: ['red', NO_CONTACT] };
  /** The state of an agent: { level, words, note }. */
  function agentState(h) {
    const last = h.last_seen && html`Last contact ${parts.moment(h.last_seen)}`;
    const [level, words, note = last] = h.state === 'pending' ? ['amber', 'New computer', ''] : h.state === 'revoked' ? ['grey', 'Removed']
      : TROUBLE[h.trouble] ? [...TROUBLE[h.trouble], ...(h.identity_ended && h.not_after ? [`Identity ended ${date(h.not_after)}`] : [])]
      : h.agent_version || h.last_seen ? ['green', 'Connected', ''] : ['grey', 'No contact yet', ''];
    return { level, words, note };
  }
  const works = (h) => h.state === 'active' && !h.trouble && !!h.last_seen;
  const AGENT = ['host_silent', 'host_identity_expired', 'host_identity_copied', 'host_identity_returned', 'host_suspended_after_restore'];
  const aboutAgent = (i) => i.alerts.some((a) => AGENT.includes(a.condition));
  /** What keeps the agent of this computer from its work, as a step. Its alert and its state both lead here. */
  function agentStep(data, tone = 'primary') {
    const h = data.host;
    if (!h) return null;
    const { alerts } = data.parts.agent;
    const step = V.hostInspection.attention(h, V.backup?.restoreIsOpen(alerts), alerts.find((a) => a.state === 'open' && a.condition === 'host_identity_returned' && a.objectId === h.id));
    if (!step) return null;
    // The head of the page already says that a new computer waits.
    return { whole: true, note: h.state === 'pending' ? step.next : html`${step.says} ${step.next}`,
      control: repairs() && { confirm: () => confirmButton(h, tone), resume: () => resumeButton(h, alerts, h.trouble === 'copied' ? '' : tone),
        install: () => button(html`Install an agent…<span class="visually-hidden"> ${h.hostname}</span>`, { action: 'agent-downloads', data: { id: h.id }, tone }) }[step.does]?.() };
  }
  function mayDo(h) {
    if (h.state === 'pending') return 'Nothing until it is confirmed';
    if (h.state === 'suspended') return 'Nothing until you resume it';
    if (h.identity_ended) return 'Nothing until it connects again';
    if (h.mode !== 'deliver') return 'Inspect only';
    return h.windows_role_report === 'blocked' ? 'Only inspects services: blocked on the computer' : h.windows_roles === '-' ? 'Delivers certificates, changes no service' : 'Delivers certificates';
  }
  const newer = (h, updates = h.agent_updates) => h.state === 'active' && updates?.available_version && h.agent_version && updates.available_version !== h.agent_version ? updates.available_version : '';
  /** Whether the agent can be updated from here now. The dialog and the server check it again. */
  const updatable = (h) => !!newer(h) && !!h.agent_updates.available_sha256 && h.agent_update_supported && h.agent_update_policy !== 'off' && !h.agent_updates.policy_cause &&
    !['queued', 'leased', 'downloaded'].includes(h.agent_updates.latest?.state) && !(h.environment === 'production' && h.agent_update_policy === 'automatic');
  function agentMenu(h) {
    const act = (label, action, more = {}) => button(label, { action, data: { id: h.id, ...more } }), active = h.state === 'active', connects = V.hostInspection.connects(h);
    return [
      // Taking the permission back needs no agent.
      h.mode === 'deliver' ? ['active', 'suspended'].includes(h.state) && may('deploy') && !api.isSample() && act('Switch to inspect only…', 'host-mode', { mode: 'inspect' }) : connects && manages() && act('Allow delivery…', 'host-mode', { mode: 'deliver' }),
      updatable(h) && manages() && act(V.hostInspection.updateAgentLabel(h), 'update-host-agent'),
      active && manages() && act('How the agent is updated…', 'host-agent-update-policy'),
      connects && manages() && linkButton('Request a certificate from it…', '#requests?host=' + encodeURIComponent(h.hostname)),
      ['active', 'suspended'].includes(h.state) && manages() && act('Rename…', 'rename-host'),
      ['active', 'suspended'].includes(h.state) && manages() && act('Remove the agent…', 'revoke-host'),
      h.state === 'revoked' && manages() && act('Delete permanently…', 'delete-host'),
    ].filter(Boolean);
  }
  /** The last contact, and the state of the agent where that is more than a contact. */
  const contact = (h) => {
    const { level, words, note } = agentState(h);
    return works(h) ? at(h.last_seen) : html`<div class="two-lines"><div>${parts.state(level, words)}</div>${note && html`<div class="muted">${note}</div>`}</div>`;
  };
  function agentPart(data) {
    const { host: h, parts: { agent } } = data;
    const inventory = h.observations?.inventory, found = inventory?.result?.certificates?.length, menu = agentMenu(h);
    const part = (name) => views.host.render(agent, { part: name });
    return html`${V.hostInspection.status(h.id)}<div class="system-access">${details([
        ['Last contact', contact(h)],
        ['Agent', html`${h.agent_version ? `Version ${h.agent_version}` : 'Version not reported'}${newer(h) && html`<small>Version ${newer(h)} is ready.</small>`}`],
        ['May do', mayDo(h)],
        ...(h.adcs_permission ? [['AD CS certificate requests', V.adcs.permission(h)]] : []),
      ])}<div class="actions">${inspect(h)}${menu.length > 0 && rowMenu('agent-more', h.hostname, '', menu)}</div></div>
      ${h.state !== 'pending' && html`${parts.fold('agent-found', 'Certificates and services found on it', inventory ? html`${found ? count(found, 'certificate', 'certificates') : 'none'}, read ${parts.moment(inventory.observed_at)}` : 'not read yet', part('found'))}
      ${!h.linux && h.state === 'active' && h.agent_version && parts.fold('agent-roles', 'Services the agent may change', '', part('roles'))}`}
      ${technical('agent-technical', part('details'))}`;
  }

  // ---- one system: settings and removal -------------------------------------------------------
  /** The places that keep to a window of their own, named under the system's window. */
  function ownWindows(c, mayChange) {
    const list = (c.bindings || []).filter((b) => b.deliveryWindow);
    return list.length > 0 && html`<p class="hint">${list.length === 1 ? 'One place has' : `${list.length} places have`} a window of ${list.length === 1 ? 'its' : 'their'} own: ${list.map((b) => `${parts.placeName(b, b.kind)} (${V.systemParts.windowSummary(b.deliveryWindow)}${model.stuckWindow(b) && b.deliveryWindow.state !== 'invalid' ? ', has to be corrected' : ''})`).join('; ')}.${mayChange && ' Change it at the place.'}</p>`;
  }
  /** What it means that a system has no window. A blackout period still holds it, and a place can have its own. */
  function noWindow(c) {
    const places = c.bindings || [], own = places.filter((b) => b.deliveryWindow).length;
    if (own && own === places.length) return 'None. Every place here has a window of its own.';
    if (c.deliveriesHeld) return `None. ${model.heldText(c)}`;
    return own ? 'None. New versions are delivered at any time where a place has no window of its own.' : 'None. New versions are delivered at any time.';
  }
  /** The time rule of a system in the line of its closed settings. It speaks for all places only while none has its own window. */
  function scheduleWords(data) {
    if (data.paused) return 'deliveries are paused';
    const rules = data.bindings?.length ? data.bindings.map((b) => model.ruleOf(data, b)) : [data];
    if (rules.some(model.stuckWindow)) return 'a maintenance window has to be corrected';
    if ((data.bindings || []).some((b) => b.deliveryWindow)) return 'maintenance windows differ by place';
    return data.deliveriesHeld?.until ? `nothing new before ${ui.dateTime(data.deliveriesHeld.until)}` : data.deliveryWindow ? 'maintenance window set' : '';
  }
  function settingsPart(data) {
    const { system: s, parts: { consumer: c } } = data;
    const own = manages() && !data.systemManaged && s.via !== 'this_server';
    const w = c?.deliveryWindow;
    return html`${s.consumers.length > 1 && html`<nav class="system-consumers" aria-label="Groups"><p class="muted">The places here belong to ${s.consumers.length} groups. Each has its own settings.</p>
        ${s.consumers.map((x) => html`<a class="button" href="${consumerHref(x.id)}" data-open="settings" ${x.id === c.id && html`aria-current="true"`}>${x.name}</a>`)}</nav>`}
      <ul class="system-settings">
        ${c && html`<li><div><strong>New versions get here by themselves</strong><p>${c.paused ? 'Off. Nothing new is delivered. What is served now stays.' : 'On. VERNIMP delivers renewed certificates when the schedule allows.'}</p></div>
          ${(own || data.teamManaged) && !api.isSample() && !data.platformAdminNeeded && button(c.paused ? 'Turn on' : 'Turn off', { action: 'pause-consumer', data: { id: c.id, paused: String(!c.paused) } })}</li>
        <li><div><strong>Maintenance window</strong><p>${w ? html`${w.state === 'invalid' ? '' : `${V.systemParts.windowDays[w.days]}, ${w.startUtc} to ${w.endUtc} ${w.timeZone || 'UTC'}${w.endUtc < w.startUtc ? ', ends the next day' : ''}. `}${V.systemParts.windowState(c)}` : noWindow(c)}</p>${ownWindows(c, own)}</div>
          ${own && button(w ? 'Change…' : 'Set…', { action: 'delivery-window', data: { id: c.id } })}</li>
        ${V.blackouts?.systemRow(c, own)}
        ${own && (s.consumers.length > 1 || s.name !== c.name) && html`<li><div><strong>Name of the group</strong><p>${c.name}</p></div>${button('Rename…', { action: 'rename-consumer', data: { id: c.id } })}</li>`}
        ${own && html`<li><div><strong>Old certificates on it</strong><p>Versions that are not used any more, and when VERNIMP removes them.</p></div>${linkButton('Review…', '#consumers/retention?consumer=' + encodeURIComponent(c.id))}</li>`}`}
        ${own && html`<li><div><strong id="remove-consumer-heading">Remove this system</strong><p>VERNIMP stops renewing and checking what is here. Installed certificates stay in use.</p></div>${button('Remove this system…', { action: 'remove-system', data: { id: s.id }, tone: 'danger' })}</li>`}
      </ul>`;
  }

  // What else can hold a system, in the server's words, and where it is settled.
  const HOLDS = [
    [/open certificate requests?\b/i, 'A certificate request wants to deliver here', 'Open requests', '#requests'],
    [/approvals? in a form/i, 'An approval cannot be read, so it may name this system', 'Open approvals', '#approvals'],
    [/rules? for automatic review/i, 'A rule for automatic review names it', 'Open the setting', '#settings/server/requests'],
    [/update holds/i, 'An update of VERNIMP holds changes for now', 'Open updates', '#settings/updates'],
    [/restore/i, 'A restore of VERNIMP holds changes for now', 'Open the restore', '#settings/backup'],
  ];
  /**
   * What has to be settled before anything is removed. Removing the places also settles what only names them: approvals
   * of a place, and a delivery that stopped before it wrote. Neither is a hold.
   */
  function holdsOf(c, approvals) {
    const reason = c.actions?.remove?.allowed === false && !c.actions?.archive?.allowed ? c.actions.remove.reason || '' : '';
    const open = (c.bindings || []).map((b) => ({ d: model.bindingDelivery(b), b })).filter(({ d }) => d && (model.isActive(d) || model.isParked(d)));
    const wrote = ({ d, b }) => model.isActive(d) || !['planned', undefined].includes(model.placeOf(d, b.id)?.state);
    const jobs = Number(/(\d+) open jobs?\b/.exec(reason)?.[1] || 0);
    return [...open.filter(wrote).map(({ d }) => [`The delivery of ${d.certificateName}, version ${d.versionNumber}, ${model.isActive(d) ? 'is running' : 'stopped after it changed something'}`, 'Open the delivery', '#deployments/' + encodeURIComponent(d.id)]),
      ...(jobs > open.length ? [['A job for it is still open', 'Open jobs', '#jobs']] : []),
      ...(approvals.some((a) => a.state === 'active' && a.objects?.some((o) => o.type === 'consumer' && o.id === c.id)) ? [['An approval names this system', 'Open approvals', '#approvals']] : []),
      ...(c.discoveryDrafts || []).map((d) => [`A draft plans to deliver ${d.certificateName} here`, 'Open the draft', '#discovery/sightings/' + encodeURIComponent(d.sightingId)]),
      ...HOLDS.filter(([pattern]) => pattern.test(reason)).map(([, ...hold]) => hold)];
  }
  V.actions.register('remove-system', async (el) => {
    const data = V.current.data, s = data?.system;
    if (!manages() || s?.id !== el.dataset.id || s.via === 'this_server') return;
    const { token } = V.current, stillHere = () => token === V.current.token; // the page that it was opened from
    const root = ui.openModal(html`<h2 class="break" id="modal-title">Remove ${s.name}?</h2><p role="status">Checking what uses it…</p>`);
    const agent = data.host && ['active', 'suspended'].includes(data.host.state) ? data.host : null;
    let groups, approvals;
    try { [{ approvals }, ...groups] = await Promise.all([load('approvals'), ...s.consumers.map((c) => load('consumer', { id: c.id }))]); } catch (error) {
      if (ui.stillOpen(root)) put(root, html`<h2 class="break" id="modal-title">Remove ${s.name}?</h2><p class="error-text" role="alert">${V.forms.explain(error, { write: false })}</p>`);
      return;
    }
    if (!root.isConnected || !ui.stillOpen(root.querySelector('p'))) return;
    const holds = groups.flatMap((c) => holdsOf(c, approvals)), all = groups.flatMap((c) => (c.bindings || []).map((b) => ({ c, b })));
    put(root, html`<h2 class="break" id="modal-title">Remove ${s.name}?</h2>
      <p>${typeOf({ ...s, host: data.host })}, ${(ui.ENVIRONMENTS[s.environment] || s.environment).toLowerCase()}. VERNIMP stops renewing and checking what is here. Certificates that are installed stay in use, and the history is kept.</p>
      ${holds.length ? html`<p><strong>${holds.length === 1 ? 'One thing has' : `${holds.length} things have`} to be settled first.</strong></p>
        <ul class="system-settings">${holds.map(([words, label, to]) => html`<li><div><p>${words}.</p></div>${linkButton(label, to)}</li>`)}</ul>
        <div class="dialog-footer"><button type="button" id="remove-cancel">Close</button></div>`
      : html`<p>This is removed:</p><ul class="spaced-list">${all.map(({ b }) => html`<li>The place ${parts.placeName(b, b.kind)} with ${b.certificateName}</li>`)}
          ${all.filter(({ b }) => model.isParked(model.bindingDelivery(b))).map(({ b }) => html`<li>The stopped delivery of ${b.certificateName}. It is closed and not tried again.</li>`)}
          ${groups.length > 0 && html`<li>Its settings for deliveries</li>`}
          ${agent ? html`<li>The access of the agent. The program itself stays on the computer until you uninstall it.</li>` : s.connectionId && html`<li>The connection${data.profile && data.profile.name !== s.name && html` <strong class="break">${data.profile.name}</strong>`} and its stored credential</li>`}</ul>
        ${all.length > 0 && html`<p class="muted">If ${all.length === 1 ? 'the certificate is' : 'a certificate is'} also used elsewhere, approve its automatic renewal there again.</p>`}
        <form id="remove-system-form" novalidate><div class="field"><label for="remove-system-name">Type <strong class="break">${s.name}</strong> to confirm</label>
          <input id="remove-system-name" autocomplete="off" spellcheck="false" autocapitalize="off" aria-describedby="remove-system-result"></div>
          <div id="remove-system-result" role="alert" tabindex="-1"></div>
          <div class="dialog-footer"><button type="button" id="remove-cancel">Cancel</button><button type="submit" class="danger" id="remove-system-submit" disabled>Remove system</button></div></form>`}`);
    $('#remove-cancel', root).onclick = ui.closeModal;
    const form = $('#remove-system-form', root);
    if (!form) return $('.system-settings a', root)?.focus();
    const typed = $('#remove-system-name', form), submit = $('#remove-system-submit', form);
    const fits = () => typed.value.trim() === s.name;
    let busy = false;
    typed.addEventListener('input', () => { submit.disabled = busy || !fits(); });
    typed.focus();
    // Every press starts from what the server has now. So a step that is done is not repeated, also when its answer was
    // lost, and nothing goes that was not on the list above. What is gone already (404) is no failure.
    const reviewed = new Set([...groups.map((c) => c.id), ...all.map(({ b }) => b.id)]);
    const gone = (error) => { if (error.status === 404) return null; throw error; };
    async function rest() {
      const now = await load('system', { id: s.id }).catch(gone);
      const found = (await Promise.all((now?.consumers || []).map((c) => load('consumer', { id: c.id }).catch(gone)))).filter(Boolean);
      return { groups: found, places: found.flatMap((c) => (c.bindings || []).map((b) => ({ c, b }))),
        agent: ['active', 'suspended'].includes(now?.agent?.state) && now.hostId, connection: now && !now.hostId && now.connectionId };
    }
    const names = ({ groups: found, places, agent: host, connection }) => [...places.map(({ b }) => `the place ${parts.placeName(b, b.kind)}`),
      found.length && 'its settings for deliveries', host && 'the access of the agent', connection && 'the connection'].filter(Boolean);
    async function step(name, params, body) {
      if (!ui.stillOpen(form)) throw new api.ApiError('You closed the dialog.', { status: 409 });
      return api.call(name, { params, body }).catch(gone);
    }
    const again = () => stillHere() && V.app.reload();
    async function remove() {
      const left = await rest(), added = [...left.groups, ...left.places.map(({ b }) => b)].filter((x) => !reviewed.has(x.id));
      if (added.length) throw Object.assign(new api.ApiError('Something was added here after you opened this dialog. Close it and review the system again.', { status: 409 }), { added });
      for (const { c, b } of left.places) await step('removeBinding', { id: c.id, bindingId: b.id });
      for (const { id, name } of left.groups) {
        // Without places, the server says anew which stopped deliveries can be closed, and whether the entry can go or
        // only be put away with its history.
        let c = await step('consumer', { id });
        for (let last = ''; c?.retireDeliveryId && c.retireDeliveryId !== last; c = await step('consumer', { id })) {
          last = c.retireDeliveryId;
          await step('retireDeployment', { id: last });
        }
        if (c?.actions?.archive?.allowed) await step('archiveConsumer', { id }, { name });
        else if (c) await step('removeConsumer', { id });
      }
      if (left.agent) await step('revokeHost', { id: left.agent });
      else if (left.connection) await step('deleteConnectionProfile', { id: left.connection }, { confirmName: data.profile?.name || s.name });
    }
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (busy || !fits()) return;
      busy = submit.disabled = typed.disabled = true;
      submit.textContent = 'Removing…';
      let failure, left;
      try { await remove(); } catch (error) { failure = error; left = await rest().then(names, () => null); }
      if (!failure || left?.length === 0) {
        $('#modal').removeEventListener('close', again);
        if (ui.stillOpen(form)) ui.closeModal();
        ui.toast(`${s.name} was removed.`, { tone: 'success', carry: true });
        V.app.refreshAlerts?.();
        if (stillHere()) location.hash = '#systems';
        return;
      }
      if (!ui.stillOpen(form)) {
        ui.toast(`${s.name} was not removed completely.${left ? ` Still here: ${left.join(', ')}.` : ''}`, { tone: 'error' });
        return again();
      }
      const whole = left?.length === names({ groups, places: all, agent, connection: !agent && s.connectionId }).length;
      put($('#remove-system-result', form), html`<p class="error-text"><strong>${s.name} was not removed${whole ? '' : ' completely'}.</strong> ${failure.unreachable ? 'The server did not answer.' : V.forms.explain(failure)}</p>
        <p>${left ? `Still here: ${left.join(', ')}.` : 'What is left is not known until the server answers.'}${!failure.added && ' “Remove system” goes on where it stopped.'}</p>`);
      busy = submit.disabled = typed.disabled = !!failure.added; // the list above is no longer the whole one
      submit.textContent = 'Remove system';
      $('#remove-cancel', root).textContent = 'Close';
      $('#modal').addEventListener('close', again, { once: true });
      $('#remove-system-result', form).focus();
    });
  });

  function moreMenu(data) {
    const { system: s, host: h, id } = data;
    const own = manages() && !data.systemManaged && s.via !== 'this_server';
    const items = [
      own && s.connectionId && s.agent?.state !== 'pending' && linkButton('Add a certificate here…', V.secure.href(s.connectionId)),
      !own && teamAdd(data, 'Add a certificate here…'),
      inspect(h),
      mayPause(data) && button(data.paused ? 'Resume deliveries' : 'Pause deliveries', { action: 'pause-consumer', data: { id, paused: String(!data.paused) } }),
      own && (h ? ['active', 'suspended'].includes(h.state) && button('Rename…', { action: 'rename-host', data: { id: h.id } })
        : id && s.consumers.length === 1 ? button('Rename…', { action: 'rename-consumer', data: { id } }) : s.connectionId && linkButton('Rename…', `#consumers/connections/${encodeURIComponent(s.connectionId)}/edit`)),
      own && s.agent?.state !== 'pending' && button('Remove this system…', { action: 'remove-system', data: { id: s.id } }),
    ].filter(Boolean);
    return items.length > 0 && rowMenu('system-more', s.name, '', items);
  }

  async function findHost(diagnostics) {
    // A tray link is only a hint. Never pick an arbitrary enrollment.
    const { hosts } = await load('hosts');
    const matches = hosts.filter((h) => ['active', 'suspended'].includes(h.state) && h.hostname?.toLowerCase() === diagnostics.toLowerCase());
    return matches.length === 1 ? matches[0].id : '';
  }

  views.system = {
    section: 'consumers', parent: ['systems', 'Systems'],
    title: (d) => d.system?.name || 'System',
    async load({ id, binding = '', diagnostics }) {
      if (diagnostics && !(id = await findHost(diagnostics))) return { unresolved: diagnostics };
      const system = await load('system', { id });
      // The group that was asked for, or else the one with the place that is the reason of the state.
      const consumerId = system.places.find((p) => p.bindingId === binding)?.consumerId || system.consumers.find((c) => c.id === id)?.id || system.place?.consumerId || system.consumers[0]?.id;
      const all = !scoped();
      // The certificate whose end is the reason can be renewed from here, if its newest version is seen there now. Its page data says whether and why not.
      const renews = ending(system) && may('read') && system.place?.seen === 'right';
      const [c, connection, agent, renewal, groups] = await Promise.all([
        consumerId && views.consumer.load({ id: consumerId }),
        all && system.connectionId && views.connection.load({ id: system.connectionId }),
        all && system.hostId && views.host.load({ id: system.hostId }),
        renews && views.certificate.load({ id: system.place.certificate.id }).catch(() => null),
        Promise.all(system.consumers.filter((x) => x.id !== consumerId).map((x) => load('consumer', { id: x.id }))),
      ]);
      // A team sees the connection by its name, which only one connection has. The team's own list has the way to it.
      const teamConnection = c?.teamManaged && (c.connectionProfileId || (await V.teamAccess()).teams.find((t) => t.id === c.ownerTeamId)?.connections?.find((x) => x.name === c.connection)?.id);
      // The actions of the console find their object here: the consumer itself, its connection and its host.
      return { ...(c || {}), ...(connection ? { profile: connection.profile, adapter: connection.adapter } : {}), ...(agent ? { host: agent.host, hosts: [agent.host] } : {}),
        system, binding, renewal, groups, teamConnection, parts: { consumer: c, connection, agent } };
    },
    busy: (d) => d.system?.status.level === 'running' || (d.parts?.consumer && views.consumer.busy(d.parts.consumer)) || views.host.busy(),
    holdRefresh: () => ui.rowMenuOpen() || views.host.holdRefresh(),
    render(data, params = {}) {
      if (data.unresolved) return empty('Choose the computer', `No single active computer has the name ${data.unresolved}.`, linkButton('Open systems', '#systems?type=agent'));
      const { system: s, parts: { connection, agent } } = data;
      const about = [typeOf({ ...s, host: data.host }), s.address, s.environment === 'production' && 'production'].filter(Boolean).join(', ');
      // One cause can reach certificates of many systems, and the same certificate can end earlier elsewhere. Here counts
      // what is served here, and the date of the cause only where nobody saw it.
      const concerned = new Map(s.incidents.filter((i) => !i.nextAttemptAt || (i.nextAttemptOf?.system && i.nextAttemptOf.system.id !== s.id))
        .flatMap((i) => i.certificates).map((c) => [c.id, c.endsAt]));
      const end = s.places.filter((p) => concerned.has(p.certificate.id)).map((p) => p.servedNotAfter || concerned.get(p.certificate.id)).filter(Boolean).sort()[0];
      const said = truth(s, bindingsOf(data), data.host?.waitingKeys);
      const settings = settingsPart(data), todo = whatToDo(data, said);
      // Once on the page: as the main button where looking is what helps, otherwise beside the time of the last check.
      const check = !/>Check live</.test(todo?.text || '') && checkAll(data);
      return html`${params.back && html`<p class="back-link"><a href="${params.back}">← Back${params.from ? ` to ${params.from}` : ''}</a></p>`}
        ${title(html`${s.name}${tag(s.environment)}`, about, moreMenu(data))}
        ${data.platformAdminNeeded && html`<p class="notice"><strong>This is the console of all tenants.</strong> Only a platform administrator can change what is delivered here.</p>`}
        ${parts.answer({ level: said.level, says: said.says, proof: check ? html`<span>${said.proof}</span> ${check}` : said.proof, next: todo,
          falls: end && Date.parse(end) > ui.clock.now() && `If nobody acts, ${s.certificates === 1 ? 'the certificate' : 'the first certificate'} ends on ${date(end)}, ${ui.inDays(end)}.` })}
        ${data.host?.waitingKeys?.map((key) => html`<p class="notice break" data-waiting-key>Private key waiting for ${link(key)} since ${parts.moment(key.since)}. The agent has not confirmed installation yet.</p>`)}
        ${placesPart(data, params, said)}
        <section class="panel panel-flush system-folds" aria-label="More about ${s.name}">
          ${agent?.host ? parts.fold('system-access', 'The agent on this computer', accessWords(data), agentPart(data), ['access', 'agent'].includes(params.open) && s.agent?.state !== 'pending')
            : connection ? parts.fold('system-access', 'How VERNIMP reaches it', accessWords(data), devicePart(data, params), params.open === 'access')
            : data.connection && data.connection !== s.name && parts.fold('system-access', 'How VERNIMP reaches it', '', html`<p>${data.connection}</p>`)}
          ${data.id && parts.fold('system-history', 'What happened here', '', html`<div id="system-feed"><p class="muted" role="status">Loading…</p></div>`)}
          ${(data.id || manages()) && s.agent?.state !== 'pending' && s.via !== 'this_server' && parts.fold('system-settings', manages() ? 'Settings and removal' : 'Settings', scheduleWords(data), settings, params.open === 'settings')}
        </section>`;
    },
    bind(main, data, params) {
      if (data.unresolved) return;
      if (data.parts.agent) views.host.bind(main, data.parts.agent, params);
      // Opened by the address once. From here on the person decides what is open.
      delete params.open;
      const history = $('#system-feed', main);
      const details = history?.closest('details');
      if (!details) return;
      const show = async () => {
        if (!details.open) return;
        const ids = new Set(data.system.consumers.map((c) => c.id));
        try {
          const { deployments } = await load('deployments');
          if (!history.isConnected) return;
          const here = deployments.filter((d) => ids.has(d.consumerId)).sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt));
          put(history, here.length ? html`<ol class="system-feed">${here.slice(0, 20).map((d) => {
            const label = model.deliveryLabel(d, d.bindings?.length === 1 && !model.openParts(d).length ? d.bindings[0] : null), part = d.separatedService;
            return html`<li>${parts.toned(label)}<span><a href="#deployments/${encodeURIComponent(d.id)}">${d.certificateName}, version ${d.versionNumber}</a>${part && `, only ${V.causes.serviceName(part.kind, part.params) || model.placeLabel(part)}`}</span>${parts.moment(d.updatedAt)}</li>`;
          })}</ol>${here.length > 20 && html`<p><a href="#deployments?q=${encodeURIComponent(data.name)}">All ${here.length} deliveries</a></p>`}` : html`<p>Nothing was delivered here yet.</p>`);
        } catch (error) {
          if (history.isConnected && error.status !== 401) put(history, html`<p class="error-text">The deliveries could not be loaded. ${V.forms.explain(error, { write: false })}</p>`);
        }
      };
      details.addEventListener('toggle', show);
      show();
    },
  };

  // ---- agents ---------------------------------------------------------------------------------
  const OLD_ROOT = 'Not on the root of this tenant yet';
  const agentSpec = ({ alerts, updates }) => {
    // The same step as on the page of the computer.
    const step = (h) => agentStep({ host: h, parts: { agent: { alerts } } }, '');
    const next = (h) => step(h) ? repairs() ? { words: agentWords(h) || 'See what to do', href: href(h.id) } : { words: 'Waits for an administrator' } : { words: newer(h, updates) ? `Version ${newer(h, updates)} is ready` : '' };
    const state = (h) => agentState(h).words, first = ['New computer', ...new Set(['reinstate', 'copied', 'restore', 'clock', 'silent'].map((t) => TROUBLE[t][1])), 'No contact yet', 'Connected'];
    return {
      inventory: true, caption: 'Agents', noun: 'computers', placeholder: 'Name, address or version', sort: 'seen',
      search: (h) => [h.display_name, h.hostname, h.address, h.agent_version, state(h), mayDo(h), h.bulkCodeName, ui.ENVIRONMENTS[h.environment]], ids: (h) => [h.id],
      filters: [{ id: 'needs', label: 'Show', all: 'All', scope: true, value: (h) => (step(h) ? 'you' : ''), options: [['you', parts.NEEDS_YOU]] }, { id: 'state', label: 'Filter by state', all: 'All states', value: state, match: (h, wanted) => wanted === OLD_ROOT ? !!h.agent_root_left : state(h) === wanted,
        options: (items) => [...first.filter((words) => items.some((h) => state(h) === words)), ...(items.some((h) => h.agent_root_left) ? [OLD_ROOT] : [])] }, { id: 'mode', label: 'Filter by what it may do', all: 'All modes', value: mayDo }, V.tables.environmentFilter],
      columns: [
        { id: 'name', label: 'Computer', locked: true, value: (h) => h.display_name || h.hostname, cell: (h) => html`<div class="two-lines"><div><a href="${href(h.id)}" data-entry="${h.id}" aria-haspopup="dialog"><strong>${h.display_name || h.hostname}</strong></a>${parts.copyButton(h.display_name || h.hostname, 'computer name', h.id)}${h.unassigned ? html` <span class="tag">Unknown network</span>` : tag(h.environment)}</div>
          <div class="muted">${[h.display_name && h.hostname, platformOf(h), h.address].filter(Boolean).join(', ')}</div></div>` },
        { id: 'version', label: 'Agent version', fit: true, value: (h) => h.agent_version, cell: (h) => h.agent_version || 'Not reported' },
        { id: 'seen', label: 'Last contact', fit: true, type: 'number', words: ['needs you first', 'needs you last'], value: (h) => first.indexOf(state(h)) * FAR - Date.parse(h.last_seen || 0),
          cell: contact },
        { id: 'mode', label: 'May do', value: mayDo, cell: mayDo },
        { id: 'next', label: 'Next', cell: (h) => manages() && agentWords(h) ? step(h).control : parts.next(next(h)) },
        { ...V.tables.environmentColumn({ optional: true }) }, V.tables.plain('platform', 'Platform', platformOf), V.tables.time('created', 'Added', (h) => h.created),
        V.tables.time('identity', 'Agent identity ends', (h) => h.not_after, 'Not known', { first: 'asc' }),
        { id: 'actions', label: '', locked: true, fit: true, cell: (h) => {
          const items = h.state === 'pending' ? [] : [inspect(h), ...agentMenu(h)].filter(Boolean);
          return items.length > 0 && html`<div class="row-actions">${parts.rowMore(`agent-${h.id}`, h.hostname, items)}</div>`;
        } },
      ],
    };
  };
  views.agents = {
    detail: {
      title: 'Agent details', href: (id, h) => h?.state !== 'revoked' && href(id), local: h => h.state === 'revoked', load: (id, readEntry) => views.host.load({ id, readEntry }),
      describe(record, loaded) {
        if (record.state === 'revoked') return { name: record.hostname, sub: 'Removed computer',
          state: parts.state('grey', 'Access ended'), facts: [['Last address', record.address], ['Last contact', record.last_seen && at(record.last_seen)]],
          actions: manages() && button('Delete permanently…', { action: 'delete-host', data: { id: record.id } }), context: { hosts: [record] } };
        const h = loaded ? record.host : record, state = agentState(h);
        const step = loaded && agentStep({ host: h, parts: { agent: record } });
        const menu = loaded && h.state !== 'pending' ? agentMenu(h) : [];
        return { name: h.display_name || h.hostname, sub: [platformOf(h), h.address].filter(Boolean).join(', '),
          state: parts.state(state.level, state.words), end: h.environment && tag(h.environment),
          next: step && html`<p>${step.note}</p>${step.control}`,
          facts: [['Computer', h.hostname], ['Last contact', h.last_seen && at(h.last_seen)], ['Agent version', h.agent_version],
            ['May do', mayDo(h)], ['Agent identity ends', h.not_after && date(h.not_after)],
            ['Last inspection', h.observations?.inventory && parts.moment(h.observations.inventory.observed_at)]],
          actions: loaded && html`${inspect(h)}${menu.length > 0 && rowMenu('entry-more', h.hostname, '', menu)}`, context: { hosts: [h] } };
      },
    },
    section: 'agents', title: 'Agents', holdRefresh: ui.rowMenuOpen, load: () => views.hosts.load(),
    render(data) {
      const { hosts: all, updates, enrollmentCodes: codes, workerPort, workerNames } = data;
      const hosts = all.filter((h) => h.state !== 'revoked'), removed = all.filter((h) => h.state === 'revoked');
      const paused = hosts.filter((h) => h.state === 'suspended').length, live = codes?.items?.filter((c) => !c.revokedAt && !(Date.parse(c.expiresAt) <= ui.clock.now())).length;
      const add = manages() && button('Install an agent…', { action: 'agent-downloads', tone: 'primary' });
      const more = rowMenu('agents-more', 'agents', '', [linkButton('LDAPS overview', '#hosts?show=ldaps'),
        manages() && ui.settingOpen('address') && linkButton('Address that agents connect to', '#settings/address')].filter(Boolean));
      return html`${title('Agents', 'The agent is a program on a Windows or Linux computer. It reads and changes certificates there.', html`${may('read') && more}${add}`)}
        ${manages() && (!workerPort ? html`<p class="notice">Agents cannot connect yet: no port is set for them. ${V.serverSettings.allowed() ? button('Turn on the port…', { action: 'agent-port' }) : 'Ask a platform administrator to turn it on.'}</p>`
          : !workerNames?.length && html`<p class="notice">The certificate of this server names no address that agents can use. ${ui.settingLink('#settings/server/console?setting=allowed_hosts', 'Review the allowed names', 'Ask a platform administrator to review the allowed names')}.</p>`)}
        ${paused > 0 && V.backup?.restoreIsOpen(data.alerts) && html`<p class="notice">A backup was restored. ${ui.settingLink('#settings/backup', 'Review the restore', '')} before you resume the computers.</p>`}
        <section class="panel systems compact-list" aria-label="Agents">${hosts.length ? V.tables.list('agent', hosts, agentSpec(data))
          : empty('No agent yet', 'Install the agent on a Windows or Linux computer whose certificates VERNIMP should renew.', add)}</section>
        ${manages() && (updates || codes?.error || codes?.items?.length > 0) && html`<ul class="panel system-settings">
          ${(codes?.error || codes?.items?.length > 0) && html`<li><div><strong>Codes for many computers</strong><p>${codes.error ? `They could not be read. ${codes.error}` : live ? `${count(live, 'code is', 'codes are')} valid.` : 'None is valid now.'}</p></div>${button('Manage…', { action: 'agent-codes' })}</li>`}
          ${updates && html`<li><div><strong>Updates in lab and staging</strong><p>${updates.automatic_updates ? 'On' : 'Off'}. ${updates.available_version ? `This server ships version ${updates.available_version}.` : 'This server ships no agent.'} Agents in production are updated one by one.</p></div>${(updates.available_version || updates.automatic_updates) && button(updates.automatic_updates ? 'Turn off…' : 'Turn on…', { action: 'automatic-agent-updates' })}</li>`}</ul>`}
        ${removed.length > 0 && html`<section class="panel panel-flush">${parts.fold('agents-removed', 'Removed computers', removed.length, html`<p>Their access has ended. To use one again, run the setup of this server on it: on Windows choose Connect again, on Linux type yes when it asks to start again with a new key. It joins as a new computer.</p>
          ${V.tables.list('removed-host', removed, {
            inventory: true, caption: 'Removed computers', noun: 'computers', placeholder: 'Name or address', sort: '-seen', prefix: 'removed', quiet: true, search: (h) => [h.hostname, h.address],
            columns: [
              { id: 'host', label: 'Computer', locked: true, value: (h) => h.hostname, cell: (h) => html`<button type="button" class="link break" data-entry="${h.id}" aria-haspopup="dialog">${h.hostname}</button>${V.parts.copyButton(h.hostname, 'name', h.id)}` },
              { id: 'address', label: 'Last address', type: 'ip', value: (h) => h.address, cell: (h) => h.address },
              { id: 'seen', label: 'Last contact', type: 'date', value: (h) => h.last_seen, cell: (h) => h.last_seen ? parts.moment(h.last_seen) : 'Never' },
              { id: 'actions', label: '', locked: true, fit: true, cell: (h) => manages() && html`<div class="row-actions">${parts.rowMore(`removed-${h.id}`, h.hostname, button('Delete permanently…', { action: 'delete-host', data: { id: h.id } }))}</div>` },
            ],
          })}`)}</section>`}`;
    },
  };
  V.actions.register('agent-codes', () => {
    const codes = V.current.data?.enrollmentCodes;
    if (!codes || !manages()) return;
    const root = ui.openModal(html`<h2 id="modal-title">Codes for many computers</h2>${V.hostInspection.codes(codes)}<div class="dialog-footer"><button type="button" id="codes-close">Close</button></div>`);
    $('#codes-close', root).onclick = ui.closeModal;
  });

  V.systems = { list: listRoute, route: pageRoute, href, truth, stateOf };
})();
