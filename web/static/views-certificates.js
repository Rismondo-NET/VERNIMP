// The list of certificates and the page of one: is it served, until when, what happens next, and the one action that
// helps. The server says all of it (`status`, `next`, `places`); this file only puts it into words. The dialogs, the
// loading of a page and its rarer panels are those of views-certs.js.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, chip, when, date, inDays, title, rowMenu, empty, panel, table, fit, may, roleReason, button, linkButton, fingerprint } = V.ui;
  const { model, api, parts, tables } = V;
  const { certificateParts: old, certificateActions: actions, views } = V;
  const DAY = 86400000;
  const now = () => V.ui.clock.now();
  const time = (iso) => (iso ? Date.parse(iso) : NaN);
  const past = (iso) => time(iso) <= now();
  const readOnly = () => !!V.ui.tenantDirectoryReadOnly?.();
  const hrefOf = (c) => `#certificates/${encodeURIComponent(c.id)}`;
  // What a system serves counts. Where nobody saw it, the end of the newest version is something else and is named so.
  const unknownEnd = (c) => !c.servedNotAfter && c.systems?.length > 0;
  const lastDay = (c) => c.servedNotAfter || c.notAfter;
  const newestEnd = (c) => html`<span class="muted newest">Newest ends ${day(c.notAfter)}</span>`;
  const { moment, rowMore, fold, placeName } = parts;

  /** The text of a piece of markup, to see whether there is anything in it. */
  const textOf = (piece) => (Array.isArray(piece) ? piece.map(textOf).join('') : piece?.text ?? (piece || '')).trim();
  const filled = (pieces) => pieces.filter(textOf);
  const day = (iso) => html`<span class="nowrap">${date(iso)}</span>`;

  // ---- words of the server --------------------------------------------------------------------
  const STATUS = {
    ...parts.STATES, failed: 'Failed', ended: 'Ended', revoked: 'Revoked', act: parts.NEEDS_YOU, not_right: 'Another certificate served', archived: 'Archived', not_issued: 'Not issued',
    not_seen: 'Not seen lately', unused: 'On no system', not_accepted: parts.REFUSED,
  };
  // `trouble.kind`: the state in a few words, and what a person does about it when the cause (`trouble.code`) names no repair.
  const APPROVAL = ['approval_due', 'approval_missing'];
  const TROUBLE = {
    renewal: ['Cannot renew', 'Review the order'], change: ['Change not issued', 'Review the order'], old_served: ['Older version served', 'Deliver it'], wrong_served: ['Another certificate served', 'Deliver the right one…'],
    delivery: ['Delivery failed', 'Review the delivery'], approval_due: ['Waits for approval', 'Approve renewal…'], approval_missing: ['Waits for approval', 'Approve renewal…'],
    manual_csr_ready: ['Waits for the CA', 'Upload signed certificate…'], expiring: ['Ends soon', 'Renew now'], live_expiring: ['Ends soon', 'Renew now'],
    renewal_not_extended: ['Not extended', 'Check the CA account'], revoked_in_use: ['Revoked', 'Renew now'], leaked_key: ['Key leaked', 'Renew now'],
    not_serving: ['Not confirmed live', 'Check live'], live_stale: ['Not seen lately', 'Check live'], not_accepted: [parts.REFUSED, 'Check the chain'],
    chain_problem: [parts.REFUSED, 'Check the chain'], name_mismatch: [parts.REFUSED, 'Change certificate…'],
    host_silent: ['Agent is silent', 'Check the agent'], host_inspect_only: ['Delivery is off', 'Allow delivery…'], credential_rejected: ['Access rejected', 'Replace credential…'],
    device_identity: ['Other device answers', 'Check the device'],
  };
  const REPAIR = {
    credential_rejected: 'Replace credential…', dns_provider_authentication_failed: 'Replace credential…', dns_tsig_key_rejected: 'Replace credential…', ca_eab_rejected: 'Replace credential…', ca_eab_required: 'Enter EAB credential…',
    device_unreachable: 'Check connection…', dns_provider_unreachable: 'Check DNS provider…', dns_provider_unavailable: 'Check DNS provider…', device_identity_changed: 'Check the device',
    ca_name_refused: 'Change certificate…', ca_csr_refused: 'Change certificate…', adcs_name_policy: 'Change certificate…', caa_forbidden: 'Correct the CAA record', issuance_address_refused: 'Allow the address',
    key_leaked: 'Renew now', adcs_request_unknown: 'Enter CA request ID…', adcs_request_denied: 'Renew now', approval_missing: 'Approve renewal…',
    incomplete: 'Deliver again…', untrusted: 'Open the CA settings', name: 'Change certificate…', not_yet_valid: 'Check the clock',
  };
  const CLIENTS = { acme_server: 'ACME client', scep: 'device', est: 'device', csr: 'requester' };
  const clientOf = (c) => CLIENTS[c.source] || 'client';
  const deviceIssued = (c) => ['scep', 'est'].includes(c.source);

  // ---- the two lists --------------------------------------------------------------------------
  // The server puts each certificate into one of them and says why. Nothing here decides it again.
  const LISTS = V.certificateLists = { services: 'Servers and services', devices: 'Clients and devices' };
  const listHref = (list, q) => '#certificates' + (list === 'services' && !q ? '' : '?' + new URLSearchParams({ list, ...(q && { q }) }));
  /** The list that the address asks for: services, devices or all. */
  V.certificateList = () => {
    const wanted = new URLSearchParams((globalThis.location?.hash || '').split('?')[1]).get('list');
    return wanted === 'all' || Object.hasOwn(LISTS, wanted) ? wanted : 'services';
  };
  const KEPT = { not_issued: 'nothing is issued yet', system: 'a system uses it', registration: 'devices enroll with it', console: 'the console uses it', watched: 'it belongs to a watched service',
    in_use: 'it is in use', server: 'servers can use it', any: 'it can be used for anything', unlisted: 'it can be used for anything', ca: 'it can issue certificates', other: 'it is not for clients', unreadable: 'its purpose cannot be read' };
  const profileOf = (c) => `${(c.enrollmentProtocol || '').toUpperCase()} profile${c.enrollmentProfile ? ` ${c.enrollmentProfile.name}` : ''}`;
  /** Why one that came through a profile for devices is with the servers and services. */
  const keptWords = (c) => c.categoryReason && (KEPT[c.categoryReason] || KEPT.unreadable);
  // In order says that it is issued and valid. Nobody sees whether the device installed it.
  const DEVICE = { in_order: ['green', 'In order', 1], ending: ['amber', 'Ends soon', 3], ended: ['amber', 'Ended', 5], waiting: ['amber', 'Waits for somebody', 4], revoked: ['grey', 'Revoked', 0] };
  const REASONS = { est: 'Its device has not renewed it', scep: 'Its device has not renewed it', by_client: 'Its device has not renewed it', early: 'Its device can renew it later', enroll_again: 'Renewal is off in the profile', intune: 'Needs a new request from Intune', disabled: 'The profile is off', missing_ca: 'The CA has no certificate',
    intune_pending: 'The report to Intune is pending', intune_failed: 'Intune refused the report', scep_acme_withheld: 'The new certificate is held back' };
  const reasonOf = (c) => REASONS[c.deviceReason] || '';
  const INTUNE = { pending: 'Waits to be reported', sent: 'Reported', failed: 'Refused' };
  const deviceState = (c) => { const [level, words] = DEVICE[c.deviceState] || ['grey', 'Not known']; return html`${parts.state(level, words)}${reasonOf(c) && html`<small>${reasonOf(c)}</small>`}`; };
  // One that its client holds is stored as paused, because VERNIMP never renews it. The server does not call it that either.
  const isPaused = (c) => c.paused && !c.source;

  // Devices enroll with it, so its key goes to no system. The server names the profiles only to a person who may read them.
  const enrolls = (c) => c.registrationOnly || c.registrationFor?.length > 0;
  /** One line for each profile. A team member reads only that there is one. */
  const profilesOf = (c) => {
    if (!c.registrationFor?.length) return ['Reserved for SCEP registration'];
    const kind = (p) => `${p.protocol.toUpperCase()} profile`, named = c.registrationFor.filter((p) => p.name);
    if (!named.length) return [html`Used by ${c.registrationFor.length > 1 ? `${c.registrationFor.length} ${kind(c.registrationFor[0])}s` : `${/^[AEIOU]/.test(kind(c.registrationFor[0])) ? 'an' : 'a'} ${kind(c.registrationFor[0])}`}`];
    return named.map((p) => html`Used by ${kind(p)} ${readOnly() ? p.name : html`<a href="#settings/scep/${encodeURIComponent(p.id)}">${p.name}</a>`}`);
  };

  const unsigned = (c) => c.source === 'csr' && !c.currentVersion && !c.archived;

  // Where a system still serves something, the page also tells the trouble behind a date that ends.
  const troubled = (c) => ['failed', 'act', 'not_right', 'not_accepted', 'leaked'].includes(c.status?.code) && c.trouble;
  // The replacement was seen everywhere, and only the revocation is open.
  const replaced = (c) => c.status?.code === 'act' && c.trouble?.kind === 'leaked_key';
  const toDo = (t) => (t.kind === 'renewal' && !t.code ? 'Retry the order' : t.code === 'device_refused' ? `Review the ${t.kind === 'renewal' ? 'order' : 'delivery'}` : (t.code !== t.kind && REPAIR[t.code]) || TROUBLE[t.kind]?.[1] || 'Open the alert');
  const red = (c) => c.status?.level === 'red';
  function stateWords(c) {
    const words = c.leakedKeyValid && red(c) ? 'Key leaked' : replaced(c) ? 'Leaked key still valid' : c.trouble?.kind === 'renewal' && troubled(c) && !c.currentVersion ? 'Cannot be issued'
      : (troubled(c) && (TROUBLE[c.trouble.kind]?.[0] || c.trouble.title)) || ((c.source || enrolls(c)) && c.status?.code === 'unused' ? 'Valid' : STATUS[c.status?.code]) || 'Not known';
    return isPaused(c) && words !== 'Paused' ? `${words}, paused` : words;
  }
  const stateOf = (c) => parts.state(c.status?.level || 'grey', stateWords(c));

  /** What happens next: { words, person }, where person says that it waits for somebody. `renews` is the date it renews by itself. */
  /** Whose approval is missing, in the words for the reader. */
  const yours = () => (may('manage') ? 'your approval' : 'an approval');
  function nextOf(c) {
    const { at, kind, early, about } = c.next || {}, t = c.trouble;
    const act = (words) => ({ words, person: true });
    if (kind === 'running') return { words: parts.planned(c.next) };
    if (kind === 'ca_decides') return act('Ask the CA to approve it');
    if (kind === 'attempt') return { words: at ? html`Tries again ${moment(at)}` : 'Tries again by itself' };
    if (replaced(c)) return act('Revoke the old version…');
    if (deviceIssued(c) && t?.kind === 'expiring' && !past(c.notAfter)) return act('Check device renewal');
    if (t && !APPROVAL.includes(t.kind) && (kind !== 'by_client' || troubled(c))) return act(toDo(t));
    if (APPROVAL.includes(t?.kind) || (kind === 'approve' && !early)) return act(at && !past(at) ? html`Approve by ${date(at)}` : 'Approve renewal…');
    if (unsigned(c)) return act('Sign the CSR…');
    if (c.next?.deliver) return act('Deliver it');
    if (kind === 'by_client') return { words: c.status?.code === 'ended' ? `Not renewed by its ${clientOf(c)}` : c.status?.code === 'revoked' ? 'Needs a new request' : `Its ${clientOf(c)} renews it` };
    if (c.leakedKeyValid) return act('Renew now');
    if (['ended', 'revoked'].includes(c.status?.code)) return act('Renew now');
    if (c.status?.code === 'not_issued') return act('Issue');
    if (kind === 'by_hand') return at ? { words: html`Renew by hand from ${date(at)}` } : act('Renew by hand');
    if (early) return { words: html`Renews ${date(at)}, ${about === 'delivery' && 'its delivery '}needs ${yours()} by then`, renews: at };
    if (kind === 'renew') return { words: at ? html`Renews ${date(at)}` : 'Renews now', renews: at || new Date(now()).toISOString() };
    return kind === 'repair' ? act('See what to do') : { words: kind === 'paused' ? 'Does not renew' : '' };
  }

  // ---- the list -------------------------------------------------------------------------------
  // Each group is what its rows show: something to do in "Next", a date within 30 days, no system, "Paused", "Ended".
  const waits = (c) => !red(c) && (nextOf(c).person || c.status?.level === 'amber');
  const RANK = { amber: 4, running: 2, green: 1, grey: 0 };
  const rank = (c) => (red(c) ? 5 : c.status?.level === 'grey' && c.status.code === 'ended' ? -1 : waits(c) ? Math.max(3, RANK[c.status?.level] || 0) : RANK[c.status?.level] || 0);
  const GROUPS = [
    ['open', parts.NEEDS_YOU, (c) => nextOf(c).person],
    ['soon', 'Renews in 30 days', (c) => time(nextOf(c).renews) <= now() + 30 * DAY],
    ['unused', 'On no system', (c) => !c.systems?.length && !c.source && !enrolls(c)],
    ['paused', 'Paused', isPaused],
    ['ended', 'Ended', (c) => c.status?.code === 'ended'],
  ];
  // `renewal`: by which rule each one renews. The overview counts and links them by the same words.
  const RULES = { approve: 'Wait for an approval', by_client: 'Renewed by their client', by_hand: 'Renewed by hand', on_hold: 'Renewal on hold', none: 'No renewal planned', renew: 'Renew by themselves' };
  // The overview asks in the words of the server. A bookmark can still carry one of the earlier list, such as "Renewal due".
  const DEVICE_GROUPS = { open: ['ending', 'ended', 'waiting'], ended: ['ended'] };
  const inGroup = (c, wanted) => { if (c.category === 'devices' && GROUPS.some(([id]) => id === wanted)) return !!DEVICE_GROUPS[wanted]?.includes(c.deviceState); const group = GROUPS.find(([id]) => id === wanted); return group ? !!group[2](c) : RULES[wanted] ? c.renewal === wanted : [c.next?.kind, c.status?.code, V.ui.certificateState(c)[1]].includes(wanted); };

  /** Whether the reader can do what the row waits for. The page of the certificate asks the server for each action. */
  const DELIVERY = ['delivery', 'old_served', 'wrong_served', 'not_serving', 'live_stale'];
  const able = (c) => !readOnly() && (unsigned(c) ? may('sign_csr') : may('manage') || (c.teamManaged && !APPROVAL.includes(c.trouble?.kind) && c.next?.kind !== 'approve') || (may('deploy') && (c.next?.deliver || DELIVERY.includes(c.trouble?.kind))));
  function nextCell(c) {
    const { words, person } = nextOf(c);
    return parts.next(!person ? { words } : able(c) ? { words, href: hrefOf(c) } : { words: 'Waits for an administrator' });
  }
  function rowActions(c) {
    if (!actions.managesInventory()) return '';
    const remove = actions.archiveAction(c), approve = c.next?.early && may('manage') && approveButton(c);
    const items = filled([!c.source && !enrolls(c) && linkButton('Add to a system…', old.addPlaceHref(c)), approve, remove]);
    return items.length > 0 && rowMore(`certificate-actions-${c.id}`, c.name, items);
  }
  /** The way from a search in one list to everything. */
  const inAll = (counts) => counts?.devices > 0 && ((q) => html`This list has only a part of the certificates. <a href="${listHref('all', q)}">Search all ${counts.total}</a>`);
  /** `all`: the complete inventory, where each row says which list it is in. */
  function listOf(certificates, consoleNames, counts, all) {
    const byEnd = [...certificates].sort((a, b) => (time(lastDay(a)) || Infinity) - (time(lastDay(b)) || Infinity));
    const sans = (c) => (c.sans?.length ? c.sans.map((s) => s.value) : c.names);
    const { plain } = tables;
    const others = (c) => c.names.filter((n) => n !== c.name).length;
    const device = (c) => c.category === 'devices';
    return tables.list(all ? 'every-certificate' : 'certificate', byEnd, {
      inventory: true, caption: all ? 'All certificates' : 'Certificates', noun: 'certificates', placeholder: 'Name, system, CA or serial number', sort: '-state', elsewhere: !all && inAll(counts),
      search: (c) => [c.name, c.names, sans(c), c.enrollmentProfile?.name, all && LISTS[c.category], c.systems?.map((s) => s.name), c.registrationFor?.map((p) => p.name), c.caProfile, c.serial, c.ownerTeamName, c.templateName, V.ui.keyName(c.keyPolicy), c.environment, c.source, stateWords(c), textOf(nextOf(c).words)],
      filters: [
        { id: 'state', label: 'Show', all: 'All', match: inGroup, words: (word) => RULES[word] || STATUS[word] || (word === 'attempt' && 'Tried again by itself'), options: GROUPS.map(([id, label]) => [id, label]), scope: true },
        { id: 'ca', label: 'Filter by CA', all: 'All CAs', value: (c) => c.caProfile },
        tables.environmentFilter,
      ],
      columns: [
        { id: 'name', label: 'Certificate', locked: true, value: (c) => c.name,
          cell: (c) => html`<a href="${hrefOf(c)}" data-entry="${c.id}" aria-haspopup="dialog"><strong>${wrapped(c.name)}</strong></a>${parts.copyButton(c.name, 'certificate name', c.id)}${others(c) > 0 && html` <span class="muted" title="${c.names.join(', ')}">+${others(c)}</span>`}
            ${parts.tag(c.environment)}${!readOnly() && V.consoleTLS?.inventoryLink(c, consoleNames)}${keptWords(c) && html`<small class="break">${profileOf(c)}: ${keptWords(c)}</small>`}` },
        ...(all ? [{ id: 'list', label: 'List', value: (c) => LISTS[c.category], cell: (c) => LISTS[c.category].replace(' and ', '\u00a0and ') }] : []),
        { id: 'system', label: 'System', value: (c) => c.systems?.[0]?.name, cell: (c) => html`${(c.systems?.length
          ? html`${c.systems[0].name}${c.systems.length > 1 && html` <span class="muted" title="${c.systems.map((s) => s.name).join(', ')}">+${c.systems.length - 1}</span>`}` : !enrolls(c) && html`<span class="muted">${device(c) ? profileOf(c) : deviceIssued(c) ? 'Installation unknown' : c.source ? 'With its client' : 'None'}</span>`)}
            ${enrolls(c) && profilesOf(c).map((line) => html`<small class="break">${line}</small>`)}` },
        { id: 'state', label: 'State', type: 'severity', value: (c) => (device(c) ? Math.min(4, DEVICE[c.deviceState]?.[2] ?? 0) : rank(c)), cell: (c) => (device(c) ? deviceState(c) : stateOf(c)) },
        { id: 'expires', label: 'Until', type: 'date', first: 'asc', value: (c) => (unknownEnd(c) ? null : lastDay(c)),
          cell: (c) => (!lastDay(c) ? parts.none : unknownEnd(c) ? newestEnd(c) : date(lastDay(c))) },
        { id: 'renewal', label: 'Next', type: 'date', first: 'asc', value: (c) => c.next?.at, cell: (c) => (!device(c) ? nextCell(c) : ['in_order', 'ending'].includes(c.deviceState) ? parts.next({ words: 'Its device renews it' }) : parts.none) },
        plain('ca', 'CA', (c) => c.caProfile),
        { id: 'bindings', label: 'Places', type: 'number', first: 'desc', optional: true, value: (c) => c.totalBindings, cell: (c) => c.totalBindings },
        plain('team', 'Owner team', (c) => c.ownerTeamName),
        plain('key', 'Key type', (c) => V.ui.keyName(c.keyPolicy), { fit: true }),
        plain('serial', 'Serial number', (c) => c.serial, { cell: (c) => (c.serial ? html`<code class="break">${c.serial}</code>` : parts.none) }),
        plain('sans', 'Subject names', (c) => sans(c).join(', ')),
        plain('template', 'Template', (c) => c.templateName),
        plain('dns', 'DNS providers', (c) => c.dnsProfile),
        ...(actions.managesInventory() ? [{ id: 'actions', label: '', locked: true, fit: true, cell: rowActions }] : []),
      ],
    });
  }
  /** Those that clients and devices got through SCEP or EST. No system has one, so there is no column for it. */
  function deviceList(certificates, counts) {
    const { plain } = tables, id = (c) => c.enrollmentProfile?.id || '', names = new Map(certificates.map((c) => [id(c), c.enrollmentProfile?.name || '']));
    const byEnd = [...certificates].sort((a, b) => (time(a.notAfter) || Infinity) - (time(b.notAfter) || Infinity));
    const reported = certificates.some((c) => c.intuneReport);
    return tables.list('device-certificate', byEnd, {
      inventory: true, caption: LISTS.devices, noun: 'certificates', placeholder: 'Name, profile, CA or serial number', sort: '-state', elsewhere: inAll(counts),
      search: (c) => [c.name, c.names, c.enrollmentProfile?.name, c.enrollmentProtocol, c.caProfile, c.serial, c.ownerTeamName, DEVICE[c.deviceState]?.[1], reasonOf(c)],
      filters: [
        { id: 'state', label: 'Show', all: 'All', value: (c) => c.deviceState, words: (state) => DEVICE[state]?.[1] || state, options: Object.entries(DEVICE).map(([state, [, words]]) => [state, words]), scope: true },
        { id: 'profile', label: 'Filter by profile', all: 'All profiles', value: id, words: (profile) => names.get(profile) || 'Another profile', options: () => [...names].filter(([profile]) => profile).sort((a, b) => a[1].localeCompare(b[1])) },
        { id: 'protocol', label: 'Filter by protocol', all: 'All protocols', value: (c) => c.enrollmentProtocol, words: (p) => p.toUpperCase() },
        // Only a link sets it, so that its row count is that of the overview. Without one there is no such choice.
        { id: 'reason', label: 'Filter by reason', all: 'All reasons', value: (c) => c.deviceReason, words: (reason) => REASONS[reason] || 'One reason', options: [] },
        tables.environmentFilter,
      ],
      period: { label: 'Filter by issue date', value: (c) => c.issuedAt },
      columns: [
        { id: 'name', label: 'Certificate', locked: true, value: (c) => c.name, cell: (c) => html`<a href="${hrefOf(c)}" data-entry="${c.id}" aria-haspopup="dialog"><strong>${wrapped(c.name)}</strong></a>${parts.copyButton(c.name, 'certificate name', c.id)} ${parts.tag(c.environment)}` },
        ...(names.has('') ? [] : [{ id: 'profile', label: 'Profile', value: (c) => c.enrollmentProfile.name, cell: (c) => html`<span class="break">${c.enrollmentProfile.name}</span>` }]),
        { id: 'protocol', label: 'Protocol', fit: true, value: (c) => c.enrollmentProtocol, cell: (c) => c.enrollmentProtocol.toUpperCase() },
        { id: 'issued', label: 'Issued', type: 'date', value: (c) => c.issuedAt, cell: (c) => (c.issuedAt ? day(c.issuedAt) : parts.none) },
        { id: 'expires', label: 'Until', type: 'date', first: 'asc', value: (c) => c.notAfter, cell: (c) => (c.notAfter ? day(c.notAfter) : parts.none) },
        { id: 'state', label: 'State', type: 'severity', value: (c) => DEVICE[c.deviceState]?.[2], cell: deviceState },
        ...(reported ? [plain('intune', 'Intune', (c) => INTUNE[c.intuneReport], { optional: false, cell: (c) => (INTUNE[c.intuneReport] ? html`<span class="nowrap">${INTUNE[c.intuneReport]}</span>` : parts.none) })] : []),
        plain('ca', 'CA', (c) => c.caProfile),
        plain('team', 'Owner team', (c) => c.ownerTeamName),
        plain('serial', 'Serial number', (c) => c.serial, { cell: (c) => (c.serial ? html`<code class="break">${c.serial}</code>` : parts.none) }),
        plain('names', 'Names', (c) => c.names.join(', ')),
        ...(actions.managesInventory() ? [{ id: 'actions', label: '', locked: true, fit: true, cell: (c) => { const remove = actions.archiveAction(c); return remove && rowMore(`certificate-actions-${c.id}`, c.name, [remove]); } }] : []),
      ],
    });
  }
  /** A long name may break after a dot or a hyphen, not inside a word. */
  const wrapped = (name) => String(name).split(/(?<=[.-])/).map((part, i) => html`${i > 0 && html`<wbr>`}${part}`);

  Object.assign(views.certificates, {
    bind(main, { counts, list }) {
      const menu = main.querySelector('#certificate-export');
      if (!menu) return;
      const trigger = main.querySelector('[popovertarget=certificate-export]');
      const category = list === 'devices' || (list !== 'all' && counts?.devices > 0);
      menu.addEventListener('click', event => {
        if (event.target.closest('a[download]')) {
          menu.hidePopover();
          trigger.focus({ preventScroll: true });
        }
      });
      menu.addEventListener('beforetoggle', event => {
        if (event.newState !== 'open') return;
        if (trigger.hasAttribute('aria-busy')) return event.preventDefault();
        const key = main.querySelector('.certificate-list [data-table]')?.dataset.table;
        const filtered = category || (key && tables.searched(key));
        menu.querySelector('#export-scope').hidden = !filtered;
        if (filtered) menu.setAttribute('aria-describedby', 'export-scope');
        else menu.removeAttribute('aria-describedby');
      });
    },
    render({ certificates, counts, list = 'services', teams = [], archived = [], consoleNames = [], reissues }) {
      // Without a certificate of a device there is one list, and nothing says that there could be two.
      const split = counts?.devices > 0 || list === 'devices', all = split && list === 'all';
      const manage = may('manage');
      const secure = manage || teams.some((team) => team.access === 'manage');
      const add = (tone) => secure && linkButton('Add a certificate…', '#secure', tone);
      const some = certificates.length > 0;
      const create = manage ? linkButton('Certificate without a system…', '#certificates/new')
        : teams.some((team) => team.canCreateCertificate) && button(secure ? 'Certificate without a system…' : 'New certificate…', { action: 'team-certificate-new', tone: secure ? '' : 'primary' });
      const rare = filled([secure && create, manage && linkButton('Create a manual CSR…', V.monitor.manualHref()), may('sign_csr') && linkButton('Sign a CSR…', '#certificates/sign-csr'),
        actions.managesInventory() && some && !all && button('Replace certificates…', { action: 'replace-certificates' })]);
      const more = rare.length > 0 && rowMenu('certificates-more', 'certificates', '', rare);
      const whose = readOnly() ? 'Read only' : V.ui.role() === 'scoped' ? 'Certificates of your teams' : '';
      const about = !split ? whose : html`${whose && `${whose}, `}${all ? `${counts.total} in both lists` : html`<a href="${listHref('all')}">${counts?.total ?? 0} in both lists</a>`}`;
      const tabs = split && V.ui.tabs('Certificates', Object.entries(LISTS).map(([id, label]) => ({ href: listHref(id), current: id === list, label: html`${label} <span>${counts?.[id] ?? 0}</span>` })));
      const exports = (some || counts?.total > 0) && views['reports-inventory']?.exportMenu(teams);
      if (list === 'devices') return html`${title('Certificates', about, exports, tabs)}
        <section class="panel certificate-list" aria-label="${LISTS.devices}">${some ? html`<p class="list-note">Issued through SCEP and EST. VERNIMP does not see whether a device has installed its certificate.</p>${deviceList(certificates, counts)}`
          : empty('No certificate of a client or device', 'They appear here once a device gets one through a SCEP or EST profile.')}</section>${archivedList(archived)}`;
      const heading = title('Certificates', about, some && (secure || create || more) ? html`${more}${exports}${secure ? add('primary') : create}` : exports, ...(split ? [tabs] : []));
      return html`${heading}${V.caReissue?.line(reissues)}
      ${some ? html`<section class="panel certificate-list" aria-label="Certificates">${listOf(certificates, consoleNames, counts, all)}</section>`
        : html`<section class="panel">${empty(split ? 'No certificate of a server or service yet' : 'No certificates yet', secure ? 'Choose a system: VERNIMP reads what it serves today, or orders a new certificate, and renews it from then on.' : 'Nobody has given you access to a certificate yet.',
          (secure || create || more) && html`<div class="actions">${secure ? add('primary') : create}${more}</div>`)}</section>`}
      ${archivedList(archived)}`;
    },
  });
  const archivedList = (archived) => actions.managesInventory() && archived.length > 0 && html`<details class="destination" id="archive-history" data-detail="archived"><summary>Archived certificates (${archived.length})</summary>
        <p>VERNIMP does not renew or deliver them. Installed copies stay on their systems.</p>
        ${tables.list('archived', archived, {
          caption: 'Archived certificates', noun: 'archived certificates', placeholder: 'Name or CA', sort: 'name', prefix: 'archived', quiet: true,
          search: (c) => [c.name, c.names, c.caProfile], ids: (c) => [c.id],
          columns: [
            { id: 'name', label: 'Certificate', locked: true, value: (c) => c.name, cell: (c) => html`<a class="break" href="${hrefOf(c)}">${c.name}</a><small class="break">${c.names.join(', ')}</small>` },
            { id: 'issuer', label: 'CA', value: (c) => c.caProfile, cell: (c) => html`<span class="break">${c.caProfile}</span>` },
            tables.environmentColumn(),
            { id: 'actions', label: 'Actions', locked: true, cell: actions.archiveAction },
          ],
        })}</details>`;

  // What the search and the filters leave is what the person means to replace.
  V.actions.register('replace-certificates', () => {
    const shown = tables.matching('certificate');
    if (!shown.length) return V.ui.toast('The list shows no certificate to replace. Change the search or the filters first.');
    V.caReissue.choose(tables.searched('certificate') ? shown.map((c) => c.id) : null);
    return undefined;
  });

  // ---- one certificate: the answer ------------------------------------------------------------
  const WORST = ['other', 'old', 'stale', 'never', 'cannot', 'right'];
  const earliest = (list) => list.map((p) => p.servedNotAfter).filter(Boolean).sort((a, b) => time(a) - time(b))[0];
  const systemLink = (p) => html`<a href="#consumers/${encodeURIComponent(p.consumerId)}?binding=${encodeURIComponent(p.bindingId)}">${p.system.name}</a>`;

  /** The first place where clients can refuse the right certificate, and why: the verdict of parts.js, as on the page of the system. */
  const refusedOf = (c) => (c.places || []).map((place) => ({ place, ...parts.verdict(place, c.status).refusal })).find((x) => x.code);

  /** What is served where: the worst thing first, and how it is known. `dated` is false below a heading that has the date. */
  // The server names a team member only the systems of their own teams.
  const nowhere = () => V.ui.role() === 'scoped' ? 'on no system of your teams' : 'on no system';
  /** The one system that all of these places are on, as a link, or how many places they are. */
  function whoOf(some, places) {
    const one = new Set(some.map((p) => p.system.id)).size === 1;
    return { one, who: one ? systemLink(some[0]) : some.length === places.length ? `All ${places.length} places` : `${some.length} of ${places.length} places` };
  }
  // What the target or its agent reported (`installed`). Nobody saw it served, and not every target can say it.
  const REPORTED = ['undelivered', 'other', 'none', 'old', 'unknown', 'right'];
  const reportedOf = (p) => (p.installed === 'version' ? (p.installedVersion === p.currentVersion ? 'right' : 'old') : p.installed || 'unknown');
  function installedOf(c, places, until) {
    const kind = REPORTED.find((k) => places.some((p) => reportedOf(p) === k)), some = places.filter((p) => reportedOf(p) === kind), [first] = some;
    const whole = whoOf(some, places), who = whole.one ? whole.who : whole.who.replace(/^All/, 'all');
    const read = some.length === 1 && first.installedAt && html` Read there ${moment(first.installedAt)}.`;
    const ready = `Version ${c.currentVersion} is ready.`;
    return {
      undelivered: () => ({ says: html`Nothing was delivered to ${who} yet.`, proof: `${ready}${some.every((p) => p.nextBy === 'vernimp') ? ' VERNIMP delivers it by itself when no pause or delivery window holds it back.' : ''}` }),
      right: () => ({ says: html`The right certificate is installed on ${who}${until(c.notAfter)}.`, proof: html`It cannot be seen live.${read}` }),
      old: () => ({ says: some.some((p) => p.installedVersion !== first.installedVersion) ? html`Older versions are installed on ${who}.` : html`Version ${first.installedVersion} is installed on ${who}.`, proof: html`${ready} It cannot be seen live.${read}` }),
      other: () => ({ says: html`Another certificate is installed on ${who}.`, proof: html`${ready} It cannot be seen live.${read}` }),
      none: () => ({ says: html`No certificate is installed on ${who}.`, proof: ready }),
      unknown: () => ({ says: html`What is installed on ${who} is not known.`, proof: 'It cannot be seen live, and the system has not reported it.' }),
    }[kind]();
  }
  function servedOf(c, dated = true) {
    const until = (iso) => (!iso || !dated ? '' : past(iso) ? html`, which ended on ${day(iso)}` : html`, until ${day(iso)}`);
    const places = c.places || [];
    if (c.deleted) return { says: 'Deleted permanently.', proof: 'VERNIMP no longer holds its private keys, and the name is free again. Deleting did not revoke issued copies.' };
    if (c.archived) return { says: 'Archived. VERNIMP does not renew or deliver it.', proof: 'Installed copies stay on their systems. Archiving did not revoke them.' };
    if (!c.currentVersion && c.versions?.some((v) => v.deviceCheck === 'pending'))
      return { says: 'VERNIMP is checking the certificate before sending it to the device.' };
    if (!c.currentVersion && c.versions?.some((v) => v.deviceCheck === 'withheld'))
      return { says: 'VERNIMP withheld the certificate from the device.', proof: 'Review the withheld certificate under Versions and decide whether to revoke it.' };
    if (!c.currentVersion) return { says: 'No certificate has been issued yet.' };
    if (c.source && !places.length) return { says: past(c.notAfter) ? html`It ended on ${day(c.notAfter)}.` : html`It is valid until ${day(c.notAfter)}.`,
      proof: deviceIssued(c) ? (past(c.notAfter) ? 'Enroll the device again. It cannot renew with an expired certificate.' : 'VERNIMP issued this certificate. Check installation on the device.')
        : `Its ${clientOf(c)} holds it${c.source === 'csr' ? ' and requests the next one' : past(c.notAfter) ? ' and has not renewed it' : ' and renews it'}. VERNIMP does not see where it is installed.` };
    if (c.requesterKey && !places.length) return { says: !dated ? 'VERNIMP does not deliver it.' : past(c.notAfter) ? html`It ended on ${day(c.notAfter)}.` : html`It is valid until ${day(c.notAfter)}.`,
      proof: 'The requester holds its private key and installs it. VERNIMP does not see where.' };
    if (!places.length && enrolls(c)) {
      const [first, ...rest] = profilesOf(c), lines = (all) => all.map((line, i) => html`${i > 0 && html`<br>`}${line}.`);
      return dated ? { says: past(c.notAfter) ? html`It ended on ${day(c.notAfter)}.` : html`It is valid until ${day(c.notAfter)}.`, proof: lines([first, ...rest]) } : { says: html`${first}.`, proof: lines(rest) };
    }
    if (!places.length) return { says: !dated ? `It is ${nowhere()}.` : past(c.notAfter) ? html`It ended on ${date(c.notAfter)}, and it is ${nowhere()}.` : html`It is valid until ${date(c.notAfter)}, but ${nowhere()}.`, proof: '' };
    const doubt = refusedOf(c);
    if (doubt) return { says: html`Clients can refuse the certificate on ${systemLink(doubt.place)}.`, proof: html`${doubt.short}. ${doubt.why} Seen ${moment(doubt.place.checkedAt)}.` };
    const kind = c.status?.code === 'undelivered' ? 'cannot' : WORST.find((seen) => places.some((p) => p.seen === seen)) || 'right';
    const some = places.filter((p) => p.seen === kind).sort((a, b) => (time(a.servedNotAfter) || Infinity) - (time(b.servedNotAfter) || Infinity));
    const { one, who } = whoOf(some, places);
    const first = some[0];
    const verb = (word) => (one ? word : { serves: 'serve', has: 'have' }[word]);
    const rest = places.length - some.length;
    const good = rest > 0 && places.every((p) => p.seen === kind || p.seen === 'right');
    const others = good && ` The other ${rest === 1 ? 'place serves' : `${rest} places serve`} the right one.`;
    const seen = html`Seen by connecting to ${some.length === 1 ? first.endpoint : `${some.length} addresses`}, ${moment(some.map((p) => p.checkedAt).filter(Boolean).sort()[0])}.`;
    switch (kind) {
      case 'other': return { says: html`${who} ${verb('serves')} another certificate${until(earliest(some))}.`, proof: html`${seen}${others}` };
      case 'old': return { says: html`${who} still ${verb('serves')} an older version${until(earliest(some))}.`, proof: html`Version ${c.currentVersion} is ready. ${seen}${others}` };
      case 'right': return { says: html`${who} ${verb('serves')} ${c.leakedKeyValid || past(first.servedNotAfter) ? `version ${c.currentVersion}` : 'the right certificate'}${until(earliest(some))}.`, proof: seen };
      case 'stale': {
        const what = first.servedVersion === c.currentVersion ? 'the right certificate' : first.servedVersion ? `version ${first.servedVersion}` : 'another certificate';
        const silent = first.attemptedAt && time(first.attemptedAt) > time(first.checkedAt);
        return { says: some.length === 1 && first.checkedAt ? html`${who} served ${what} on ${date(first.checkedAt)}.` : html`What ${one ? who : who.replace(/^All/, 'all')} ${verb('serves')} now is not known.`,
          proof: html`${silent ? 'It has not answered since. ' : ''}${some.length === 1 ? 'Whether it still does is not known.' : 'The last live check is too old.'}${others}` };
      }
      case 'never': {
        const told = { right: 'version', old: 'version' }[reportedOf(first)] || reportedOf(first);
        return { says: html`${who} ${verb('has')} not been seen yet.`,
          proof: html`${some.length === 1 && { version: html`Version ${first.installedVersion} was installed ${moment(first.installedAt)}. `, other: html`It reported another certificate ${moment(first.installedAt)}. `, none: 'It reported that no certificate is installed. ' }[told]}Version ${c.currentVersion} ends on ${date(c.notAfter)}.${others}` };
      }
      default: {
        const { says, proof } = installedOf(c, some, until);
        return { says, proof: html`${proof}${others}` };
      }
    }
  }

  /** A revoked version, and who still uses it. */
  function revokedOf(c) {
    const used = (c.rows || []).filter(({ binding: b }) => b.revokedInUse?.length);
    if (!used.length) {
      const newest = c.versions.find((v) => v.number === c.currentVersion);
      if (c.source) return { says: `Version ${c.currentVersion} is revoked.`, proof: `Its ${clientOf(c)} has to request a new certificate. VERNIMP does not see where this one is installed.` };
      return { says: `Version ${c.currentVersion} is revoked.`, proof: newest?.acmeRevocation ? old.acmeOutcomes[newest.acmeRevocation.state] : servedOf(c).says };
    }
    const [{ consumer, binding: b }] = used, seen = b.revokedInUse.map((u) => u.seenAt).sort().at(-1);
    return { says: used.length === 1 ? html`<a href="${actions.bindingHref(consumer, b)}">${consumer.name}</a> still uses a revoked certificate.` : `${used.length} places still use a revoked certificate.`,
      proof: html`${used.length === 1 && `It uses ${model.revokedVersions(b)}. `}${b.revokedInUse.some((u) => u.live) ? 'Seen live' : 'Read back'} ${moment(seen)}.` };
  }

  /** The heading says the problem when there is one. What is served then follows below it. */
  function answerOf(c) {
    if (!c.archived && c.status?.code === 'revoked') return revokedOf(c);
    const ending = ['ended', 'ends_soon'].includes(c.status?.code) && !c.source;
    const t = ending ? c.trouble : troubled(c), end = lastDay(c);
    if (c.archived) return servedOf(c);
    const below = (says, dated) => { const truth = c.currentVersion ? servedOf(c, dated) : {}; return { says, proof: truth.says && html`${truth.says} ${truth.proof}` }; };
    const ends = end && html` ${unknownEnd(c) ? `Version ${c.currentVersion}` : 'The certificate'} ${past(end) ? 'ended' : 'ends'} on ${day(end)}.`;
    if (ownRequest(c)?.state === 'pending') return below(`The ${c.currentVersion ? 'renewal' : 'order'} waits for the administrator of the CA.`);
    if (withheldReason(c)) return below('AD CS issued the certificate, but VERNIMP withheld it.');
    if (deviceIssued(c) && c.trouble?.kind === 'expiring' && c.trouble.cause) {
      const { summary, nextStep, page, evidence } = c.trouble.cause;
      const until = evidence?.expiresAt;
      const previous = until && time(until) !== time(c.notAfter);
      const profile = !readOnly() && c.scepProfileId && page === `settings/scep/${c.scepProfileId}`;
      return { says: summary, proof: html`${previous && html`The last certificate available to the device ${past(until) ? 'ended' : 'ends'} ${moment(until)}. `}${nextStep}
        ${profile && html`<a href="#${page}">Open enrollment profile</a>`}` };
    }
    if (isPaused(c) && (!t || ending)) return below(html`Renewal is paused.${ends}`, false);
    if (!t) return servedOf(c);
    if (t.kind === 'change') return below('The change of this certificate was not issued.');
    if (t.kind === 'renewal') return c.currentVersion ? below(html`The renewal fails.${ends}`, false) : below('The certificate cannot be issued.');
    if (APPROVAL.includes(t.kind)) {
      const what = !c.currentVersion ? 'order' : c.approvalGap === 'deliver' ? 'delivery' : 'renewal';
      const by = c.approvalNeededBy && !past(c.approvalNeededBy) && !c.issueJob?.approvalQuestion;
      return below(by ? html`The next ${what} needs ${yours()} by ${day(c.approvalNeededBy)}.` : `The ${what} waits for ${yours()}.`);
    }
    if (t.kind === 'delivery') return below('The last delivery failed.');
    if (deviceIssued(c) && t.kind === 'expiring') return servedOf(c);
    if (['expiring', 'live_expiring'].includes(t.kind)) return end ? below(html`${ends}`, false) : servedOf(c);
    if (t.kind === 'manual_csr_ready') return below('The renewal waits for your CA.');
    if (t.kind === 'leaked_key') {
      const which = c.versions.filter((v) => v.keyLeaked).map((v) => v.number).sort((a, b) => a - b).join(' and ') || c.currentVersion;
      return below(replaced(c) ? `The leaked key of version ${which} is replaced, but still valid.` : `The private key of version ${which} leaked.`);
    }
    return ['old_served', 'wrong_served'].includes(t.kind) || refusedOf(c) || !t.title ? servedOf(c) : below(`${t.title}.`);
  }

  function fallsOf(c) {
    const end = c.servedNotAfter;
    if (c.archived || !c.places?.length) return '';
    if (c.leakedKeyValid) return `Until the ${replaced(c) ? 'old version is revoked' : 'key is replaced'}, whoever has the leaked key can pose as this service.`;
    if (c.status.code === 'revoked') return 'Clients that check for revocation reject it already.';
    if (!end) return ''; // nobody saw what is served
    if (past(end)) return 'Clients do not trust it any more.';
    const renews = c.next.kind === 'renew' && !['old_served', 'wrong_served'].includes(c.trouble?.kind) || c.trouble?.kind === 'change';
    return ['red', 'amber'].includes(c.status.level) && !renews && c.trouble?.kind !== 'wrong_served' && !c.rows?.some(({ next }) => next.waits && !next.primary) && !['running', 'attempt'].includes(c.next.kind) && `If nobody acts, clients stop trusting it then.`;
  }

  // ---- one certificate: the life line ---------------------------------------------------------
  // A lane for each version that is somewhere, for the newest one, and for one that is planned or ordered, all to scale.
  // The server says where each version is and whether it is on its way (`versions[].use`), and what `next` is about.
  const month = new Intl.DateTimeFormat('en-GB', { month: 'short' });
  const isUsed = ({ use = {} }) => !!(use.live || use.lastSeen || use.installed || use.work);
  function noteOf(c, v) {
    const { live, lastSeen, installed, work } = v.use || {}, all = c.places?.length || 0;
    const of = (n) => (n < all ? ` at ${n} of ${all} places` : '');
    if (work) return { delivering: 'being delivered', rolling_back: 'being rolled back' }[work];
    if (live) return `in service${of(live)}`;
    if (installed) return `installed${of(installed)}`;
    if (lastSeen) return `last seen in service${of(lastSeen)}`;
    if (all) return c.places.every((p) => ['right', 'old', 'other'].includes(p.seen)) ? 'not in service' : 'newest';
    if (deviceIssued(c)) return 'issued for the device';
    return c.source ? `held by its ${clientOf(c)}` : c.requesterKey ? 'held by the requester' : enrolls(c) ? 'in use' : V.ui.role() === 'scoped' ? 'not on your systems' : 'on no system';
  }
  function lifeOf(c) {
    if (c.archived || !c.versions?.length) return '';
    const T = time, at = now();
    const newest = c.versions.find((v) => v.number === c.currentVersion);
    if (!newest) return '';
    const lanes = c.versions.filter((v) => (v === newest || isUsed(v)) && T(v.notAfter) > T(v.issuedAt)).sort((a, b) => a.number - b.number);
    if (!lanes.length) return '';
    const bad = c.status.level === 'red' ? 'is-red' : c.status.level === 'amber' ? 'is-amber' : '';
    const lane = (v, k, note) => ({ k, name: `Version ${v.number}`, note, from: T(v.issuedAt), to: T(v.notAfter), end: [`${past(v.notAfter) ? 'Ended' : 'Ends'} ${date(v.notAfter)}`, inDays(v.notAfter)] });
    const rows = lanes.map((v) => ({ ...lane(v, isUsed(v) || lanes.length === 1 ? 'service' : 'ready', noteOf(c, v)), seen: v.use?.live ? (v === newest && lanes.length > 1 ? 'is-live' : bad || 'is-live') : '' }));
    const { from, to } = rows[0], life = to - from;
    // The version before is replaced only when every place has the newest one.
    const before = lanes.length === 1 && c.places?.length > 0 && c.places.every((p) => p.seen === 'right' || (p.seen === 'cannot' && reportedOf(p) === 'right')) && c.versions.find((v) => v.number === newest.number - 1);
    if (before) rows.unshift(lane(before, 'old', 'replaced'));
    const { kind, about, early, at: nextAt } = c.next, next = `Version ${newest.number + 1}`, asked = ownRequest(c)?.state === 'pending';
    const alone = kind === 'approve' && about === 'delivery' ? ', its delivery needs an approval' : early ? ', needs an approval' : '';
    if (lanes.length === 1 && (kind === 'renew' || alone) && T(nextAt) > at) {
      rows.at(-1).hand = T(nextAt);
      rows.push({ k: 'plan', name: next, note: `planned${alone}`, from: T(nextAt), to: T(nextAt) + life, end: [`Renews ${date(nextAt)}`, inDays(nextAt)] });
    } else {
      const note = about === 'order' ? { repair: 'waits for a repair', approve: early ? `planned${alone}` : 'waits for approval', running: c.next.waitsFor ? `waits for ${c.next.waitsFor} to make the key` : 'being ordered', ca_decides: 'waits for the CA', attempt: 'tried again by itself' }[kind]
        : lanes.length === 1 && (kind === 'renew' || alone ? `due now${alone}` : kind === 'by_hand' && (c.manual?.pending ? 'waits for your CA' : 'you order it'));
      const due = nextAt || (!asked && c.renewalStartsAt);
      if (note) rows.push({ k: 'missing', name: next, note, end: !due || past(due) ? ['Not issued yet', ''] : ['attempt', 'ca_decides'].includes(kind) ? [asked ? 'VERNIMP asks again' : 'Next attempt', moment(due)] : [`Due ${date(due)}`, inDays(due)] });
    }
    const lo = Math.min(from - 0.18 * life, at - 0.12 * life);
    const hi = lanes.length > 1 ? Math.max(...rows.map((r) => r.to || 0)) : to + 0.42 * life;
    const x = (t) => Math.max(0, Math.min(100, ((t - lo) / (hi - lo)) * 100));
    const pct = (t) => `${x(t).toFixed(2)}%`;
    const line = (cls, a, b) => b > a && html`<line class="${cls}" x1="${pct(a)}" x2="${pct(b)}" y1="0" y2="0" />`;
    const spanDays = (hi - lo) / DAY;
    const step = [1, 2, 3, 6, 12, 24, 60].find((m) => spanDays / 30.4 / m <= 7) || 120;
    const ticks = [];
    if (spanDays > 45) for (let k = 1, start = new Date(lo); k < 9; k++) {
      const t = new Date(start.getFullYear(), Math.floor(start.getMonth() / step) * step + k * step, 1);
      if (x(+t) > 3 && x(+t) < 94 && Math.abs(x(+t) - x(at)) > 10) ticks.push([pct(+t), step >= 12 ? t.getFullYear() : t.getMonth() === 0 || step >= 6 ? `${month.format(t)} ${t.getFullYear()}` : month.format(t), Math.abs(x(+t) - x(at)) < 22]);
    }
    return html`<div class="life ${bad}">${rows.map((r) => html`<div class="life-row is-${r.k}"><div class="life-name"><b>${r.name}</b><span>${r.note}</span></div>
        <svg class="life-line" aria-hidden="true"><line class="life-now" x1="${pct(at)}" x2="${pct(at)}" y1="0" y2="100%" /><svg y="50%" overflow="visible">
          ${r.k === 'service' ? html`${line('life-past', r.from, Math.min(at, r.to))}${r.hand ? html`${line('life-rest', at, r.hand)}${line('life-tail', r.hand, r.to)}` : line('life-rest', at, r.to)}
            ${!r.hand && html`<line class="life-end" x1="${pct(r.to)}" x2="${pct(r.to)}" y1="-8" y2="8" />`}` : r.k !== 'missing' && line('life-base', r.from, r.to)}
          ${!!r.hand && html`<rect class="life-step" x="${pct(r.hand)}" y="0" width="2" />`}
          ${r.k === 'plan' && html`<svg x="${pct(r.from)}" overflow="visible"><path class="life-renew" d="M0-7 7 0 0 7-7 0Z" /></svg>`}
          ${r.k === 'service' && html`<svg x="${pct(at)}" overflow="visible"><circle class="life-seen ${r.seen}" r="5" /></svg>`}</svg></svg>
        <div class="life-ends"><b>${r.end[0]}</b><span>${r.end[1]}</span></div></div>`)}<div class="life-row life-axis" aria-hidden="true"><span></span><svg height="18"><text class="is-now" x="${pct(at)}" y="13" text-anchor="${x(at) < 8 ? 'start' : 'middle'}">Today</text>
      ${ticks.map(([p, words, near]) => html`<text class="${near ? 'is-near' : ''}" x="${p}" y="13" text-anchor="middle">${words}</text>`)}</svg><span></span></div></div>`;
  }

  // ---- one certificate: what to do ------------------------------------------------------------
  const nextStep = (c) => (readOnly() || c.archived || !c.rows ? null : V.certificateNext(c, V.current.params?.leaked));

  // Causes that can pass by themselves: only then is the same attempt again the main button. Every other cause needs a change first.
  const PASSES = new Set(['parked', 'device_unreachable', 'device_rate_limited', 'delivery_outcome_unknown', 'binding_chain_unconfirmed', 'binding_upload_read_back_pending', 'verification_propagation_pending',
    'dns_provider_throttled', 'dns_provider_unavailable', 'dns_provider_unreachable', 'dns_provider_write_unknown', 'dns_record_set_changed', 'adcs_lease_not_used', 'adcs_rpc_not_dispatched', 'lease_expired',
    'transport_timeout', 'transport_not_connected', 'acm_unavailable', 'aws_secrets_unavailable', 'keyvault_unavailable', 'application_graph_unavailable', 'application_read_unavailable', 'application_token_unavailable',
    'panos_commit_busy', 'flytimp_busy', 'flytimp_installing', 'flytimp_deployment_running', 'styrimp_busy', 'styrimp_installing', 'styrimp_deployment_running']);
  const passes = (cause) => !cause?.code || !!cause.evidence?.credentialReplaced || PASSES.has(cause.code);
  const NAMES = ['ca_name_refused', 'ca_csr_refused', 'certificate_template_refused', 'adcs_name_policy'];
  /** The change that helps against a cause, as { control, advice }. Without a control the page leads to the order or the delivery. */
  function wayOut(c, cause, row) {
    const { dnsProfileId: dns, caProfileId: ca } = cause.evidence || {};
    const refused = cause.code === 'device_refused';
    const advice = refused ? (row ? 'Change what the system objects to, then deliver again.' : `Check the ${dns ? 'DNS provider and its zone' : 'account at the CA and the requested names'}, then retry.`)
      : V.causes.nextOf(cause, { here: hrefOf(c), certificateHref: hrefOf(c) })?.text || '';
    if (!row && NAMES.includes(cause.code) && textOf(V.replacements?.changeAction(c))) return { advice, control: V.replacements.changeAction(c, 'primary') };
    if (!row && refused && (dns || ca) && may('manage') && !api.isSample()) return { advice,
      control: linkButton(dns ? 'Open DNS provider' : 'Open CA', V.repair.pageOf({ type: dns ? 'dns_profile' : 'ca_profile', id: dns || ca }), 'primary') };
    const step = V.causes.nextOf(cause, { here: hrefOf(c), certificateHref: hrefOf(c) });
    return { advice, control: step?.want === 'link' && step.href && ![hrefOf(c), '#certificates'].includes(step.href) && V.causes.stepButton(step, 'primary') };
  }

  /** The latest request at an AD CS, while it is that of the latest order. */
  const ownRequest = (c) => (c.adcsRequest && (!c.issueJob || c.adcsRequest.jobId === c.issueJob.id) ? c.adcsRequest : null);
  // An operator-entered number may point to somebody else's certificate.
  function withheldReason(c) {
    const r = ownRequest(c);
    if (r?.state === 'failed' && r.disposition === 'adcs_invalid_certificate' && !r.device && !r.requestIdEnteredByOperator) return c.issueJob?.error?.replace(/^terminal: /, '');
  }
  /** What helps when clients can refuse the right certificate. */
  function acceptButton(c, { code, place }) {
    const row = c.rows?.find(({ binding }) => binding.id === place.bindingId);
    if (code === 'untrusted') return may('manage') && linkButton('Open the CA settings', '#settings/ca', 'primary');
    if (code === 'name') return html`${row && linkButton('Open the system', actions.bindingHref(row.consumer, row.binding))}${V.replacements?.changeAction(c, 'primary')}`;
    return code === 'incomplete' && row && redeliverButton(row, 'Deliver again…', 'primary');
  }

  // Without evidence nobody can say whether the CA or a DNS provider refused an order. It was never a system that serves.
  const orderSentence = (cause) => (cause.code === 'device_refused' && !cause.evidence?.endpoint ? 'The order was refused, and repeating it would not help.' : V.causes.sentence(cause));

  /** A CA that is asked by hand: the CSR goes out and the signed certificate comes back. Null while nothing is to be done. */
  function manualStep(c) {
    const m = c.manual, r = m?.pending, by = c.next.at && !past(c.next.at) && c.next.at;
    const act = (label, action, tone, more) => button(label, { action, data: { id: c.id, ...(r && { request: r.id }), ...more }, tone });
    const cancel = r && may('manage') && act('Cancel CSR…', 'manual-csr-cancel');
    const generate = !r && m && may('manage');
    if (!may('manage')) return { text: r || c.trouble?.kind === 'manual_csr_ready' ? 'An administrator sends the CSR to your CA and uploads the certificate that it signed.' : '' };
    if (r) return { text: 'Send the CSR to your CA, then upload the certificate that it signed.', more: cancel,
      note: html`The CSR was created on ${date(r.createdAt)}${r.stale && ', more than 30 days ago'}.`,
      control: html`${act('Download CSR', 'manual-csr-download')}${act('Upload signed certificate…', 'manual-csr-upload', 'primary', { environment: m.environment })}` };
    if (generate && (!by || m.renewalCSRCancelled) && !isPaused(c)) return { control: act('Generate CSR', 'manual-csr-generate', 'primary'),
      text: `${m.renewalCSRCancelled ? 'The last CSR was cancelled. ' : ''}Generate a CSR and have your CA sign it.` };
    return { more: generate && act('Generate CSR now', 'manual-csr-generate'), later: by && `VERNIMP prepares the CSR on ${date(by)}. Your CA signs it, and you upload the certificate.` };
  }

  function todoOf(c, step) {
    const row = (text, control, extra) => (text || textOf(control) || textOf(extra)) && html`<div class="certificate-next"><div>${text && html`<p>${text}</p>`}${extra}</div>${textOf(control) && html`<div class="actions">${control}</div>`}</div>`;
    if (!step || step.leaked?.leads) return '';
    const { primary, markup } = step;
    const small = (text) => text && html`<p class="muted">${text}</p>`;
    if (unsigned(c)) return row('Nobody has signed this CSR yet. VERNIMP removes it one day after it was prepared.', may('sign_csr') && linkButton('Sign the CSR…', `#certificates/sign-csr/${encodeURIComponent(c.id)}`, 'primary'));
    const manual = old.manualSigning(c) && manualStep(c);
    if (manual?.text) return row(manual.text, manual.control, small(manual.note));
    // The request at an AD CS whose result nobody knows, also that of a device.
    const request = ownRequest(c), asked = request && old.adcsActions(request);
    if (asked) return row(asked.note, html`${asked.others}${asked.enter}`);
    const job = c.issueJob;
    const story = primary.row ? model.bindingDelivery(primary.row.binding) : null;
    const held = primary.row ? !!story && model.isParked(story) : model.isParked(job) && !job.approvalQuestion;
    const record = story ? ['Review the delivery', `#deployments/${encodeURIComponent(story.id)}`] : job && job.state !== 'succeeded' && ['Review the order', `#jobs/${encodeURIComponent(job.id)}`];
    const cause = primary.row ? story?.failure : job?.cause;
    const failure = held && (primary.row ? cause?.summary || story.error : cause ? orderSentence(cause) : job.error);
    // The words of a repair on a connection, and those of a delivery that may pass, name the cause themselves.
    const told = !failure || (primary.row && primary.kind === 'repair') || (primary.note || '').includes(failure);
    const retry = !primary.row && primary.kind === 'repair' && model.canRetryJob(job, null, c.adcsRequest) && button(step.recovery === 'collect' ? 'Retry original order' : 'Retry issuing',
      { action: 'retry-job', data: { job: job.id, kind: job.kind, label: `Order for ${c.name}` }, allowed: !!c.actions?.retryOrder?.allowed, reason: c.actions?.retryOrder?.reason || roleReason('manage') });
    const tell = (text, note, main, ...others) => {
      const known = [main, ...others].some((x) => record && textOf(x).includes(`href="${record[1]}"`));
      const tries = c.next.kind === 'attempt' && c.next.at && html`VERNIMP tries again by itself ${moment(c.next.at)}.`;
      return row(text, html`${others}${main}`, html`${note && html`<p class="muted">${note}</p>`}${tries && html`<p class="muted">${tries}</p>`}${record && !known && !['none', 'wait'].includes(primary.kind) && html`<p><a href="${record[1]}">What happened</a></p>`}`);
    };
    if (request?.state === 'pending' || (['submitting', 'unknown'].includes(request?.state) && ['queued', 'running'].includes(job?.state))) {
      const pending = request.state === 'pending', parked = model.isParked(job);
      const next = job?.nextRunAt || (['attempt', 'ca_decides'].includes(c.next.kind) && c.next.at);
      const wait = pending ? `The administrator of the CA has to approve ${request.requestId ? `request ${request.requestId}` : 'the request'}.`
        : request.state === 'submitting' ? 'Waiting for a Windows agent to submit the request.'
          : 'The CA may have received the request. VERNIMP checks with the original Windows agent before sending anything else.';
      return row(wait, parked && markup('primary'), small(html`${request.startedAt && html`Request started ${when(request.startedAt)}. `}
        ${parked ? 'Once it is approved, retry the order to get the certificate.' : next ? html`VERNIMP asks again ${moment(next)}.` : 'VERNIMP checks for a reply automatically.'}`));
    }
    // Nothing goes on with this order, so a new one is the way.
    const over = ['closed', 'adcs_closed'].includes(step.recovery);
    const review = () => record && linkButton(record[0], record[1], 'primary');
    const withheld = held && !primary.row && withheldReason(c);
    if (withheld) {
      const root = withheld.startsWith('The AD CS certificate chains to another root') || withheld.startsWith('AD CS returned no valid path to a configured root');
      const detail = root ? withheld.split(/\(SHA-256 ([\da-f]{64})\)\.?/i).map((part, i) => i % 2 ? html`<br>SHA-256 fingerprint ${fingerprint(part)}<br>` : part) : withheld;
      const profile = root && c.caProfileId && may('manage') && !api.isSample() && html`<a href="#settings/ca/adcs/${encodeURIComponent(c.caProfileId)}">Review the CA profile</a>`;
      return row(html`<span class="break">${detail}</span>`, renewButton(c, 'primary') || review(), small(profile));
    }
    // The repair dialog opens from the same button as on the overview and on the page of a system.
    if (primary.kind === 'repair') return tell(told ? primary.note : failure, !told && primary.note, markup('primary'), retry, primary.fix.open);
    if (held && cause && !passes(cause) && ['retry-job', 'retry-delivery', 'review'].includes(primary.kind) && !['closed', 'adcs_closed', 'adcs_recover'].includes(step.recovery)) {
      const { advice, control } = wayOut(c, cause, primary.row);
      return tell(failure, advice !== failure && advice, control || review(), markup(''));
    }
    if (primary.kind === 'reissue' && c.status.code === 'revoked' || (!held && c.status.code === 'ended' && textOf(markup('primary')))) return row('Renewing orders a new version and delivers it.', markup('primary'));
    if (!c.currentVersion && !failure && textOf(markup('primary'))) return row(`${c.caProfile} issues it, and VERNIMP delivers it where it is used.`, markup('primary'));
    if (over && primary.kind === 'review' && textOf(renewButton(c))) return tell(failure, step.recovery === 'adcs_closed'
      ? 'The CA refused the request, or its CA profile was changed since. Correct the cause. Renewing then sends a new request.' : 'This order is closed. Renewing starts a new one.', renewButton(c, 'primary'));
    const doubt = refusedOf(c);
    if (doubt && !failure && !textOf(markup('primary'))) return row(doubt.helps, acceptButton(c, doubt));
    if (looks(c)) return row('Connect to it now to see what it serves.', checkAll('primary'));
    // A system that serves what VERNIMP delivered last was not changed by anybody. It only lacks the newest version.
    const deliveredTo = (p) => { const d = c.rows.find(({ binding }) => binding.id === p.bindingId)?.binding.deployment; return d?.state === 'succeeded' && d.versionNumber; };
    const changed = (p) => p.seen === 'other' || (p.seen === 'old' && (p.installed === 'other' || p.servedVersion !== (p.installedVersion || deliveredTo(p))));
    const wrong = !failure && !primary.row?.next.waits && !textOf(markup('primary')) && ['old_served', 'wrong_served'].includes(c.trouble?.kind) && c.places?.find(changed);
    const right = wrong && c.rows.find(({ binding }) => binding.id === wrong.bindingId), again = right && redeliverButton(right, 'Deliver the right one…', 'primary');
    if (again) return row('Somebody changed it on the system, or another system answers at this address.', again);
    if (textOf(markup('primary')) || failure || primary.kind === 'wait' || (primary.kind === 'review' && (primary.row || job?.state === 'needs_attention')))
      return tell(told ? primary.note : failure, !told && primary.note, markup('primary'), primary.kind !== 'deliver' && againButton(primary.row));
    // It ends before a system may get a new version, and there is still time to do something.
    const [ends] = endsIn(c);
    if (ends) return row(ends.period.state === 'active' ? html`It ends ${V.ui.when(ends.endsAt)}, before deliveries to ${ends.system.name} resume. Renew it, then choose Deliver now.`
      : html`It ends ${V.ui.when(ends.endsAt)}, and nothing is delivered to ${ends.system.name} at that time. Renew it before ${V.ui.when(ends.period.startsAt)}.`,
    renewButton(c, 'primary'), small(html`Blackout period “${ends.period.name}”`));
    if (c.renewalSource === 'held') return row('Automatic orders are on hold: the account at the CA needs a repair. Then renew it here.', renewButton(c, 'primary'));
    if (c.next.kind === 'paused') return row(manual ? 'VERNIMP prepares the next CSR once you resume. Your CA signs it, and you upload the certificate.' : 'VERNIMP renews and delivers it again once you resume.', old.managesCertificate(c) && button('Resume renewal', { action: 'pause-certificate', data: { id: c.id, paused: 'false' }, tone: 'primary' }));
    if (c.next.kind === 'approve' && !c.next.early) return row(c.approvalGap === 'deliver' ? 'VERNIMP may renew it, but not deliver it, until an administrator approves that.'
      : html`VERNIMP may not renew it yet. An administrator has to approve that${c.next.at && !past(c.next.at) && html` by ${date(c.next.at)}`}.`,
      html`${!c.places?.length && addButton(c)}${may('manage') && approveButton(c, 'primary')}`);
    if ((c.renewalProblem && !c.renewalProblem.startsWith('ari_')) || c.renewalOverrideDoesNotFit) return row(views.certificate.renewalTiming(c));
    if (manual?.later && c.places?.length) return row(manual.later);
    if (!c.places?.length && !c.source && !c.requesterKey && !enrolls(c) && c.currentVersion && old.managesCertificate(c)) return row('Choose where it is used. VERNIMP then installs it there and keeps it renewed.', linkButton('Add to a system…', old.addPlaceHref(c), 'primary'));
    if (c.next.early) return row(html`VERNIMP renews it on ${day(c.next.at)}${c.next.about === 'delivery' ? '. The delivery' : ' and'} needs ${yours()} by then.`, may('manage') && approveButton(c));
    return '';
  }
  /** The periods in which this certificate ends without a new version. */
  const endsIn = (c) => (c.periods || []).flatMap((period) => V.blackouts.late(period).filter((e) => e.certificate.id === c.id && e.renewsAt).map((e) => ({ ...e, period })));
  const approveButton = (c, tone = '') => button('Approve unattended renewal…', { action: 'standing-approval', data: { id: c.id }, tone });
  const renewButton = (c, tone = '') => c.versions?.length > 0 && !old.manualSigning(c) && old.managesCertificate(c) &&
    button('Renew now', { action: 'reissue-deliver', data: { id: c.id }, tone, allowed: !!c.actions?.forceRenew?.allowed, reason: c.actions?.forceRenew?.reason || roleReason('manage') });

  // ---- one certificate: places ----------------------------------------------------------------
  const addButton = (c) => old.managesCertificate(c) && !enrolls(c) && linkButton('Add to a system…', old.addPlaceHref(c));
  const SEEN_FIRST = (a, b) => WORST.indexOf(a.seen) - WORST.indexOf(b.seen);
  const redeliverButton = ({ consumer, binding: b }, label, tone) => !model.deliveryHold(consumer) && !b.unresolvedImport && !model.isActive(b.deployment) && b.versions?.length > 0
    && model.bindingDelivery(b)?.state === 'succeeded' && V.pieces.deliveryAccess('deploy', b.teamManaged ?? consumer.teamManaged).allowed
    && button(label, { action: 'redeploy', data: { consumer: consumer.id, binding: b.id }, tone });
  function deliverButton({ consumer, binding: b }, label, version) {
    const hold = model.deliveryHold(consumer);
    return button(label, { action: 'deliver', data: { consumer: consumer.id, binding: b.id, version }, allowed: V.pieces.deliveryAccess('deploy', b.teamManaged ?? consumer.teamManaged).allowed && !hold,
      reason: hold ? `Allow delivery on ${hold.host.hostname} first.` : roleReason('deploy') });
  }
  /** A delivery that VERNIMP repeats by itself. Nobody has to, but after a repair nobody wants to wait. */
  const againButton = (row) => row?.next.waits ? deliverButton(row, row.next.label, row.next.version)
    : row?.binding.redelivery && row.next.kind === 'deliver' && deliverButton(row, row.next.label, row.next.version);
  function placeActions(c, row, primary) {
    const { consumer, binding: b } = row;
    const d = model.bindingDelivery(b);
    const deliver = (label, version) => deliverButton(row, label, version);
    return filled([
      checkable(c).includes(row) && actions.checkButton(consumer, b),
      primary?.row !== row && againButton(row),
      c.reissueDelivery && c.currentVersion && d?.versionNumber !== c.currentVersion && deliver('Deliver…', c.currentVersion),
      redeliverButton({ consumer, binding: b }, 'Deliver a version again…'),
      d && linkButton('Last delivery', `#deployments/${encodeURIComponent(d.id)}`),
      consumer.worker && linkButton('Open computer', old.hostHref(consumer.worker)),
    ]);
  }
  /** What is special about a place: paused, only read, a window, or a next step of its own. */
  function placeNotes(c, primary) {
    const seen = new Set();
    return (c.rows || []).flatMap(({ consumer, binding, next }) => {
      const notes = [];
      if (!seen.has(consumer.id)) {
        seen.add(consumer.id);
        const hold = model.deliveryHold(consumer);
        if (consumer.paused) notes.push(html`<li><strong>${consumer.name}</strong> · Deliveries are paused.</li>`);
        const rule = model.ruleOf(consumer, binding);
        if (rule.deliveryWindow) notes.push(html`<li><strong>${consumer.name}</strong> · Automatic delivery: ${old.windowState(rule)}</li>`);
        for (const p of consumer.blackouts || []) notes.push(html`<li><strong>${consumer.name}</strong> · Blackout period: ${V.blackouts.line(p)}</li>`);
        if (hold && !(primary?.kind === 'allow-delivery' && primary.host?.id === hold.host.id)) notes.push(html`<li>${old.inspectOnlyNotice(consumer, hold, { id: '', checkFirst: next.kind === 'setup' })}</li>`);
      }
      if (next.kind === 'setup' && !(primary?.kind === 'setup' && primary.row?.binding === binding)) notes.push(html`<li>${V.firstSetup.control(consumer, binding, false)}</li>`);
      // Several places of one system often say the same, which is told once.
      else if (!['none', 'probe'].includes(next.kind) && next.note && primary?.row?.binding !== binding && !seen.has(consumer.id + textOf(next.note))) {
        seen.add(consumer.id + textOf(next.note));
        notes.push(html`<li><strong>${consumer.name}</strong> · ${next.note}</li>`);
      }
      return notes;
    });
  }
  /** The places whose address VERNIMP can look at now, for whoever may ask for it. */
  const checkable = (c) => (readOnly() || c.archived ? [] : c.rows || []).filter(({ consumer, binding: b }) => textOf(actions.checkButton(consumer, b)) && V.pieces.deliveryAccess('deploy', b.teamManaged ?? consumer.teamManaged).allowed);
  const checkAll = (tone = '') => button('Check live', { action: 'check-certificate', tone });
  /** Looking is what helps, so it is the main button of the page. Otherwise it stands beside the time of the last check. */
  const looks = (c) => ['not_serving', 'live_stale'].includes(c.trouble?.kind) && checkable(c).length > 0;
  V.actions.register('check-certificate', async (el) => {
    const { data, token } = V.current, rows = checkable(data);
    el.disabled = true;
    el.textContent = 'Checking…';
    const answers = await Promise.allSettled(rows.map(({ consumer, binding }) => api.call('probeBinding', { params: { id: consumer.id, bindingId: binding.id } })));
    if (token !== V.current.token) return;
    const failed = answers.find((a) => a.status === 'rejected')?.reason, right = answers.filter((a) => a.value?.verified).length, passed = right === rows.length;
    V.ui.toast(failed ? V.forms.explain(failed) : passed ? 'The check passed.' : `${right} of ${rows.length} ${rows.length === 1 ? 'place' : 'places'} passed the check.`, { tone: passed ? 'success' : 'error', carry: true });
    V.app.reload();
  });
  /** One place without anything special is told by the answer alone. */
  const single = (c, primary) => c.places?.length === 1 && !placeNotes(c, primary).length && (c.rows || []).find((row) => row.binding.id === c.places[0].bindingId);
  const shortName = (c, p) => placeName(p, c.rows?.find(({ binding }) => binding.id === p.bindingId)?.binding.kind);
  /** What a place opens to: what is served there with its three checks, what should be, and the last delivery. */
  function placeBody(c, p, row) {
    const version = p.servedVersion ? `Version ${p.servedVersion}` : 'A certificate that VERNIMP does not know', d = row && model.bindingDelivery(row.binding);
    const served = ['right', 'old', 'other'].includes(p.seen) ? html`${version}, ${past(p.servedNotAfter) ? 'ended' : 'until'} ${date(p.servedNotAfter)}
        <ul class="place-checks">${parts.checks(p, c.status).map(([level, words]) => html`<li>${parts.state(level, words)}</li>`)}</ul><small>Seen ${moment(p.checkedAt)}</small>`
      : p.checkedAt ? html`${version} was seen ${moment(p.checkedAt)}. Now it is not known.` : p.seen === 'cannot' ? 'VERNIMP cannot see from outside what is served.' : 'It has not been seen yet.';
    const facts = [['System', systemLink(p)], ['Is served', served], ['Should be served', p.currentVersion && html`Version ${p.currentVersion}, until ${date(c.notAfter)}`],
      ['Last delivery', d && html`<a href="#deployments/${encodeURIComponent(d.id)}">Version ${d.versionNumber}</a>, ${moment(d.updatedAt)}`]];
    return html`<dl class="definition">${facts.filter(([, value]) => value).map(([name, value]) => html`<div><dt>${name}</dt><dd>${value}</dd></div>`)}</dl>`;
  }
  function placesPanel(c, primary) {
    const notes = placeNotes(c, primary);
    const list = [...(c.places || [])].sort(SEEN_FIRST);
    if (!list.length || single(c, primary)) return '';
    // A place with several addresses is one row for each. The first one opens and has the menu.
    const rowOf = (p) => list.find((x) => x.bindingId === p.bindingId) === p && c.rows?.find(({ binding }) => binding.id === p.bindingId);
    return panel('Where it is used', html`${parts.places(list, {
      caption: `Places of ${c.name}`, status: c.status,
      name: (p) => html`${p.system.name}${p.label && ![p.system.name, p.endpoint].includes(p.label) && html` <span class="place-label">${shortName(c, p)}</span>`}`,
      body: (p) => (rowOf(p) || !c.rows) && placeBody(c, p, rowOf(p)),
      menu: (p) => { const row = rowOf(p), items = row ? placeActions(c, row, primary) : []; return items.length > 0 && rowMore(`place-more-${p.bindingId}`, p.system.name, items); },
    })}${notes.length > 0 && html`<ul class="plain spaced place-notes">${notes}</ul>`}`, { count: list.length, actions: addButton(c), id: 'places', flush: true });
  }

  // ---- one certificate: the rest --------------------------------------------------------------
  function versionsTable(c, route) {
    const revocation = c.platformAdminNeeded ? c.versions.some((v) => textOf(old.revocationCell(c, v))) : !readOnly() && old.revocationColumn(c);
    const bundle = !readOnly() && !c.archived && !c.source && (may('manage') || (c.platformAdminNeeded && V.ui.role() === 'admin'));
    if (!c.versions.length) return html`<p>The first version appears here once the CA has issued it.</p>`;
    return table([fit('Version'), fit('Issued'), fit('Ends'), 'SHA-256 fingerprint', ...(revocation ? [fit('Revocation')] : []), ...(bundle ? ['Download'] : [])], c.versions.map((v) => [
      html`<strong>${v.number}</strong>${v.deviceCheck === 'withheld' ? html`<small>${chip('warning', 'Withheld')}</small>`
        : v.deviceCheck === 'pending' ? html`<small>Checking</small>` : v.number === c.currentVersion && html`<small>Newest</small>`}${v.keyLeaked && html`<small>${chip('error', 'Key leaked')}</small>`}${old.priorIssuer(v)}${old.versionMatch(v, route)}
        ${v.importRestriction && html`<small>${chip('warning', v.importRestriction === 'expired' ? 'Imported expired' : 'Key below policy')} ${v.importBindingId ? 'Original place only.' : 'Renew before delivery.'}</small>`}`,
      when(v.issuedAt), html`${date(v.notAfter)}${past(v.notAfter) && html`<small>Ended</small>`}`,
      html`${fingerprint(v.fingerprint)}${V.monitor.versionTrust(c, v)}`,
      ...(revocation ? [old.revocationCell(c, v)] : []),
      ...(bundle ? [v.acmeRevocation || v.keyLeaked ? 'Delivery blocked' : button(c.platformAdminNeeded || c.keyComputer || enrolls(c) ? 'Public certificate…' : 'Delivery bundle…', { action: 'certificate-bundle', data: { id: c.id, version: v.id } })] : []),
    ]), `Versions of ${c.name}`);
  }

  function detailsBody(c) {
    const manual = old.manualSigning(c);
    const names = c.names.map((n) => html`<li><code>${n}</code></li>`);
    const dns = !c.source && !c.issuingCa && !manual && !c.adcsProfile;
    // The read-only directory of a tenant has no other page to go to.
    const leads = (href, words) => (readOnly() ? words : html`<a href="${href}">${words}</a>`);
    return html`<dl class="definition">
        <div><dt>Names</dt><dd><ul class="plain">${names}</ul></dd></div>
        <div><dt>CA</dt><dd>${c.issuingCa ? leads(V.issuingCA.href(c.issuingCa.id), c.caProfile) : c.caProfile}</dd></div>
        <div><dt>Environment</dt><dd>${V.ui.ENVIRONMENTS[c.environment] || c.environment}${c.environment === 'production' && html`<small>Each order or delivery needs an approval.</small>`}</dd></div>
        ${V.templates.certificateTemplateDetail(c)}
        ${c.source === 'acme_server' && html`<div><dt>Source</dt><dd>${leads(`#settings/acme/${c.acmeProfileId}`, 'ACME server')}<small>Account ${c.acmeAccountId}</small></dd></div>`}
        ${deviceIssued(c) && html`<div><dt>Source</dt><dd>${V.ui.role() === 'scoped' ? `${c.source.toUpperCase()} profile` : leads(`#settings/scep/${c.scepProfileId}`, `${c.source.toUpperCase()} profile`)}${c.enrollmentProfile && html` ${c.enrollmentProfile.name}`}${c.namesConfirmedByIntune && html`<small>Name confirmed by Intune</small>`}
          ${c.category && html`<small>In the list <a href="${listHref(c.category)}">${LISTS[c.category]}</a>${keptWords(c) && `, because ${keptWords(c)}`}</small>`}</dd></div>`}
        ${c.source === 'csr' && html`<div><dt>Source</dt><dd>${leads(`#certificates/sign-csr/${c.id}`, 'CSR request and downloads')}</dd></div>`}
        ${dns && !c.acmePreauthorizedOnly && c.dnsProfiles?.length > 0 && html`<div><dt>DNS providers</dt><dd><ul class="plain">${c.dnsProfiles.map((p) => html`<li>${p.name}</li>`)}</ul></dd></div>`}
        ${enrolls(c) && html`<div><dt>Enrollment</dt><dd><ul class="plain">${profilesOf(c).map((line) => html`<li>${line}</li>`)}</ul></dd></div>`}
        ${c.places?.length > 0 && html`<div><dt>Places</dt><dd><ul class="plain">${c.places.map((p) => html`<li>${p.system.name}: ${p.label}${p.endpoint && html`<small>${p.endpoint}</small>`}</li>`)}</ul></dd></div>`}
        ${c.keyPolicy && html`<div><dt>Key</dt><dd>${V.ui.keyName(c.keyPolicy)}${c.keyComputer && html`<small>${old.keyMade(c)} VERNIMP does not have it.</small>`}</dd></div>`}
        ${!c.archived && html`<div><dt>Renewal</dt><dd>${views.certificate.renewalTiming(c)}</dd></div>`}
        ${c.issueJob?.state === 'succeeded' && html`<div><dt>Latest order</dt><dd><a href="#jobs/${encodeURIComponent(c.issueJob.id)}">${when(c.issueJob.updatedAt || c.issueJob.createdAt)}</a></dd></div>`}
        ${c.removableAfter && actions.managesInventory() && !c.archived && html`<div><dt>Removal</dt><dd>After it ends on ${date(c.removableAfter)}, or after you revoke it.</dd></div>`}
        <div><dt>Certificate ID</dt><dd>${parts.copy(c.id, 'certificate ID')}</dd></div>
      </dl>
      ${dns && c.rows && !c.archived && old.dnsPlanPanel(c.plan, c.planError, c.id)}
      ${!c.source && c.rows?.length > 0 && old.dependencyPanel(c)}`;
  }

  function approvalFold(c) {
    if (readOnly() || c.source || old.manualSigning(c) || !c.rows) return '';
    const given = V.approvals.certificatePanel(c, c.approvals || [], c.rows, { bare: true });
    if (!textOf(given)) return '';
    const [approval] = V.approvals.standingOf(c.approvals || [], c.id), by = c.approvalNeededBy, delivery = c.approvalGap === 'deliver';
    const note = isPaused(c) ? `paused${approval ? `, approved ${approval.expiresAt ? `until ${date(approval.expiresAt)}` : 'without an end date'}` : ''}` : by ? `${delivery ? 'the delivery' : 'the renewal'} ${past(by) ? 'waits for an approval' : `needs an approval by ${date(by)}`}`
      : approval ? `renews by itself, approved ${approval.expiresAt ? `until ${date(approval.expiresAt)}` : 'without an end date'}` : 'not approved';
    return fold('renewal-approval', 'Unattended renewal', note, given);
  }

  function orderFold(c, recovery) {
    const job = c.issueJob;
    if (!job || job.state === 'succeeded') return '';
    const words = job.approvalQuestion ? 'waits for approval' : { queued: 'waiting', running: 'running', needs_attention: 'stopped', failed: 'failed', cancelled: 'cancelled' }[job.state] || job.state;
    const fix = V.repair?.order(job, hrefOf(c));
    const context = { step: !fix && (!recovery || !!V.causes.profileStep(job.cause)), certificateHref: hrefOf(c), here: hrefOf(c) };
    return fold('latest-order', 'Latest order', words, html`<dl class="definition">
        <div><dt>Started</dt><dd>${when(job.createdAt)}</dd></div>
        ${job.error && !job.cause && html`<div><dt>${job.state === 'cancelled' ? 'Result' : 'Cause'}</dt><dd>${job.error}</dd></div>`}
        ${job.state === 'queued' && job.nextRunAt && html`<div><dt>Next attempt</dt><dd>${when(job.nextRunAt)}</dd></div>`}
        <div><dt>Steps</dt><dd><a href="#jobs/${encodeURIComponent(job.id)}">Open the order</a></dd></div></dl>
      ${job.cause && !V.causes.repairFirst(job.cause, context) && V.causes.block(job.cause, { text: job.error, wide: true, ...context, queued: job.state === 'queued', tone: model.PARKED.includes(job.state) ? 'error' : 'warning', key: job.id })}
      ${job.canClose && html`<div class="actions">${V.orderClose?.control(job, { allowed: old.managesCertificate(c), reason: roleReason('manage') })}</div>`}`);
  }

  function requestFold(c) {
    const r = c.adcsRequest;
    return r && fold('adcs-request', 'AD CS request', r.requestId ? `number ${r.requestId}` : '', old.adcsFacts(r));
  }

  /** What stands above the answer only for some certificates. */
  function remarks(c, step) {
    const revoked = (c.rows || []).filter(({ binding: b }) => b.revokedInUse?.length);
    const newest = c.versions?.find((v) => v.number === c.currentVersion);
    const way = step?.primary.kind === 'reissue' ? ' Choose Renew now to replace it.' : '';
    return html`${V.replacements?.pendingChange(c)}${c.revisionLinks?.map((link) => html`<p class="break">${link.original ? 'Original certificate' : 'Revision'} · <a href="#certificates/${encodeURIComponent(link.id)}">${link.name}</a>${link.archived && ' (archived)'}</p>`)}
      ${c.platformAdminNeeded && html`<p class="notice"><strong>The console of all tenants uses this certificate.</strong> Only a platform administrator can change it, deliver it or download its key.</p>`}
      ${enrolls(c) && !c.archived && c.places?.length > 0 && html`<div class="notice" role="status">${profilesOf(c).map((line) => html`<p>${line}.</p>`)}
        <p>Whoever has its key on a system can read what devices send, including their challenges. Its places keep working and are renewed, but it gets no new ones. Give the system a certificate of its own.</p></div>`}
      ${c.status?.code !== 'revoked' && revoked.map(({ consumer, binding: b }) => html`<p class="notice" role="status"><strong><a href="${actions.bindingHref(consumer, b)}">${consumer.name} · ${actions.bindingIdentity(b).title}</a> still uses ${model.revokedVersions(b)}.</strong>
        ${b.revokedInUse.some((u) => u.live) ? 'Seen live' : 'Read back'} ${when(b.revokedInUse.map((u) => u.seenAt).sort().at(-1))}.${way}</p>`)}
      ${c.status?.code !== 'revoked' && !revoked.length && newest?.acmeRevocation && !c.archived && html`<p class="notice" role="status"><strong>Version ${c.currentVersion} is not delivered any more.</strong> ${old.acmeOutcomes[newest.acmeRevocation.state]}${way}</p>`}
      ${c.status?.code !== 'revoked' && !revoked.length && newest && !newest.acmeRevocation && !c.archived && (newest.adcsDevice?.revoked || c.revocations?.some((r) => r.versionId === newest.id)) && html`<p class="notice" role="status"><strong>The newest version is revoked.</strong>${way}</p>`}
      ${c.reissueDelivery && (c.rows?.some(({ binding }) => model.bindingDelivery(binding)?.versionNumber !== c.currentVersion) || (c.reissueDelivery === 'scope_changed' && !c.rows?.length)) && html`<p class="notice" role="status">${c.reissueDelivery === 'scope_changed'
        ? 'Delivery waits because the places changed after the renewal was approved. Check them, then deliver the new version.' : 'This version was issued to be delivered later. Choose Deliver when you are ready.'}</p>`}
`;
  }

  /** The way back into a task that needed this certificate. */
  function returnTo(c, route) {
    if (!c.manual || !may('manage')) return '';
    if (route.consoleName) return html`<p class="next-step">${c.manual.pending ? `Upload the signed certificate to continue setting up HTTPS for ${route.consoleName}.`
      : linkButton('Review console HTTPS', V.consoleTLS.choose(route.consoleName, c.id, route.consumer))}</p>`;
    return route.consumer && html`<p class="next-step">${c.manual.pending ? 'Return the signed certificate to continue setting up your service. ' : ''}${linkButton('Return to place review', views['certificate-new'].destination(c, route))}</p>`;
  }

  function moreOf(c, row, primary, visible, drawer) {
    if (readOnly() || c.deleted) return visible;
    const items = c.archived ? [old.certificateRenameAction(c), actions.deleteAction(c)] : [
      old.manualSigning(c) && manualStep(c).more,
      ...(row ? placeActions(c, row, primary) : []), ...(drawer || row || !c.places?.length ? [addButton(c)] : []),
      old.managesCertificate(c) && button(old.manualSigning(c) ? 'Edit CSR preparation…' : 'Edit automatic renewal…', { action: 'show-renewal', data: { id: c.id } }),
      !c.source && old.mayChange(c) && !old.versionPlan(c) && c.versions.length > 1 && button('Change version…', { action: 'plan-version-change', data: { id: c.id } }),
      V.replacements?.changeAction(c), old.certificateRenameAction(c),
      !V.leakedKey?.steps(c) && V.leakedKey?.button(c),
      actions.archiveAction(c, true),
    ];
    const kept = filled(items);
    return kept.length > 0 ? rowMenu(drawer ? 'entry-more' : 'certificate-more', c.name, visible, kept) : visible;
  }

  function summary(c, drawer = false) {
    const step = nextStep(c);
    const primary = step?.primary;
    const next = todoOf(c, step);
    const main = textOf(next).includes('primary"');
    const quiet = step && !main && !primary.row && !step.recovery && !step.leaked?.leads && renewButton(c);
    const only = !readOnly() && !c.archived && single(c, primary);
    const answer = answerOf(c);
    if (checkable(c).length && !next.text?.includes('check-certificate')) answer.proof = html`<span>${answer.proof}</span> ${checkAll()}`;
    return { step, primary, next, answer, controls: moreOf(c, only, primary, c.archived && !c.deleted ? actions.archiveAction(c, true) : quiet, drawer) };
  }
  views.certificates.detail = {
    title: 'Certificate details', href: (id) => hrefOf({ id }), pageActions: true,
    load: (id, readEntry) => views.certificate.load({ id, readEntry }),
    describe(c, loaded) {
      const info = loaded && summary({ status: { level: 'grey', code: '' }, next: { kind: 'none', at: null }, ...c }, true);
      const version = c.versions?.find((v) => v.number === c.currentVersion);
      const serial = version?.serial || c.serial;
      return { name: c.name, sub: c.caProfile, state: c.deviceState ? deviceState(c) : stateOf(c),
        end: lastDay(c) && (unknownEnd(c) ? newestEnd(c) : html`<span>Until ${day(lastDay(c))}</span>`),
        next: info && html`<p>${info.answer.says}</p>${info.next}`,
        facts: [['Environment', c.environment && V.ui.environment(c.environment)], ['Owner team', c.ownerTeamName],
          ['Names', c.names?.join(', ')], ['Version', c.currentVersion || ''], ['Serial number', serial && parts.copy(serial, 'serial number')],
          ['Key type', c.keyPolicy && V.ui.keyName(c.keyPolicy)], ['Places', c.totalBindings]],
        actions: info && html`${info.answer.proof && html`<div class="entry-proof">${info.answer.proof}</div>`}${info.controls}` };
    },
  };

  const renderBefore = views.certificate.render;
  views.certificate.holdRefresh = V.ui.rowMenuOpen;
  views.certificate.render = (given, route = {}) => {
    const c = { status: { level: 'grey', code: '' }, next: { kind: 'none', at: null }, ...given };
    // Removing from inventory with its bindings is a page of its own.
    if (!readOnly() && !c.archived && route.remove && !old.keptUntilEnd(c) && actions.managesInventory()) return renderBefore(c, route);
    const { step, primary, next, answer, controls } = summary(c);
    const extra = c.names.filter((n) => n !== c.name && !c.name.startsWith(`${n} (`));
    const issuer = c.versions?.find((v) => v.number === c.currentVersion)?.caProfile;
    const also = extra.length > 0 && `, also for ${extra.slice(0, 2).join(', ')}${extra.length > 2 ? ` and ${extra.length - 2} more` : ''}`;
    const sub = html`${c.currentVersion ? 'Issued by' : 'From'} ${issuer || c.caProfile}, ${(V.ui.ENVIRONMENTS[c.environment] || c.environment).toLowerCase()}${also}${issuer && `, the next version comes from ${c.caProfile}`}`;
    const leaked = !readOnly() && V.leakedKey?.panel(c, route.leaked);
    return html`${title(wrapped(c.name), sub, controls)}
      ${returnTo(c, route)}${remarks(c, step)}
      ${parts.answer({ level: c.archived ? 'grey' : c.status?.level || 'grey', ...answer, falls: fallsOf(c), body: lifeOf(c), next })}
      ${leaked}
      ${!readOnly() && !c.source && !c.archived && html`<div id="version-change">${old.changePanel(c)}</div>`}
      ${!c.archived && placesPanel(c, primary)}
      <section class="panel panel-flush folds" aria-label="More about ${c.name}">${!c.archived && orderFold(c, step?.recovery)}${!c.archived && requestFold(c)}${!c.archived && approvalFold(c)}
        ${fold('versions', 'Versions', c.versions.length, versionsTable(c, route), !!route.version || c.archived)}
        ${fold('details', 'Technical details', c.renewalOverrideDoesNotFit ? 'the chosen renewal time does not fit' : '', detailsBody(c))}</section>`;
  };
})();
