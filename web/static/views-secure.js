// "Add a certificate": one flow from a system to a certificate that renews by itself. It creates the ordinary
// objects through their ordinary actions (internal/lifecycle/system_setup.go); nothing here is a second way in.
//  #secure                       choose a system, or go on with an unfinished one
//  #secure/new                   add a system
//  #secure/system/<connection>   what it uses today and which certificate it gets (also #secure/host/<host>)
//                                ?place=<kind?params>, &name=<dns name> and &certificate=<id> choose in advance;
//                                #secure and #secure/new keep &certificate=<id> on the way there
//  #secure/<setup>               review, then progress
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { html, put, $, title, panel, chip, environment, when, date, button, linkButton, empty, may, toast, clock } = V.ui;
  const { api, model } = V;
  const logic = V.secureModel;
  const views = (V.views = V.views || {});
  const NAME = 'Add a certificate';
  const parent = ['secure', NAME];
  const load = (name, params) => api.call(name, { params });
  const words = (error) => V.forms.explain(error, { write: false });
  const list = (items) => items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`;
  const count = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;
  const mode = (value) => value === 'production' ? '' : environment(value);
  const kindName = (adapter) => V.connections.kindName(adapter);

  /** Teams this person may run the flow for, or null for an administrator. */
  const managedTeams = async () => (may('manage') ? null : (await V.teamAccess()).teams.filter((t) => t.access === 'manage'));
  // An installation without the agent channel has no hosts; the server answers 404 there.
  const hostList = () => load('hosts').catch((error) => { if (error.status === 404) return { hosts: [] }; throw error; });
  const mayStart = (teams) => !teams || teams.length > 0;
  const refusal = () => html`${title(NAME)}${panel('You can’t start this', html`<p>An administrator, or a manager of the team that owns the system, can do it. Ask one of them and name the system.</p>`)}`;

  // ---- 1. which system ------------------------------------------------------------------------
  const setupHref = (id) => '#secure/' + encodeURIComponent(id);
  const systemHref = (s, certificate) => s.waiting ? '#hosts/' + encodeURIComponent(s.hostId) : V.secure.href(s.id, { certificate, team: s.teamId });
  const keeping = (certificate) => certificate ? '?certificate=' + encodeURIComponent(certificate) : '';
  const standalone = () => may('manage') && html` <a href="#certificates/new">Create a certificate without a system</a>`;
  const setupState = (s) => s.state === 'draft' ? ['neutral', 'Not started'] : s.needs === 'repair' ? ['error', 'Stopped'] : s.needs === 'approval' ? ['warning', 'Waits for approval'] : ['info', 'In progress'];

  views.secure = {
    section: 'certificates',
    parent: ['certificates', 'Certificates'],
    title: NAME,
    async load({ certificate: chosen, at } = {}) {
      if (api.isSample()) return { sample: true };
      const teams = await managedTeams();
      if (!mayStart(teams)) return { refused: true };
      const [{ systemSetups }, { adapters }, connections, hosts, certificate] = await Promise.all([load('systemSetups'), load('adapters'),
        teams ? null : load('connectionProfiles'), teams ? null : hostList(), chosen ? load('certificate', { id: chosen }) : null]);
      const systems = logic.systems({ adapters, teams, connections: connections?.connectionProfiles, hosts: hosts?.hosts });
      // Nothing to choose from: the page starts with the form for the first system.
      if (!systems.length && !systemSetups.length && may('manage')) return { ...await views['secure-new'].load(), first: true, certificate };
      // The system at the address where the certificate was found is the likely one.
      const found = (s) => !!at && s.address.replace(/:\d+$/, '').toLowerCase() === at.replace(/:\d+$/, '').toLowerCase();
      if (at) systems.sort((a, b) => found(b) - found(a));
      const urgency = (s) => ['repair', 'approval'].indexOf(s.needs) + 1 || 3;
      return { setups: systemSetups.sort((a, b) => urgency(a) - urgency(b)), systems, certificate, at };
    },
    holdRefresh: () => !!$('#secure-filter')?.value || !!$('#secure-system-form'),
    busy: (data) => data.setups?.some((s) => s.state === 'open' && !s.needs),
    // The setup guide shows this start as its step First delivery, without a title of its own.
    render(data, { embedded } = {}) {
      if (data.refused) return refusal();
      if (data.first) return views['secure-new'].render(data, { embedded });
      if (data.sample) return html`${title(NAME)}${empty('Not part of the sample', 'Sign in to a VERNIMP server to add a certificate to a system.', linkButton('Back to Certificates', '#certificates'))}`;
      const chosen = data.certificate;
      const add = may('manage') && linkButton('Add a system', '#secure/new' + keeping(chosen?.id), data.systems.length ? '' : 'primary');
      return html`${!embedded && title(NAME, chosen ? html`Which system gets <strong class="break">${chosen.name}</strong>?${data.at && html` It was found at <code class="break">${data.at}</code>.`}` : html`Which system needs a certificate?${standalone()}`, data.systems.length ? add : '')}
        ${data.setups.length > 0 && !chosen && panel('Not finished', html`<ul class="secure-list">${data.setups.map((s) => html`<li><a class="secure-row" href="${setupHref(s.id)}">
            <span class="secure-name"><strong>${s.connectionName}</strong><small>${s.certificateName || s.plan.names?.[0] || ''}</small></span>
            <span class="secure-tail">${chip(...setupState(s))}<span class="secure-go">Continue</span></span></a></li>`)}</ul>`, { flush: true, count: data.setups.length })}
        ${!data.systems.length ? empty('No system yet', 'Add the firewall, server or service that needs a certificate.', add)
          : panel('Systems', html`${data.systems.length > 8 && html`<div class="secure-filter"><input type="search" id="secure-filter" aria-label="Filter systems" placeholder="Filter by name, type or address" autocomplete="off" spellcheck="false" /></div>`}
            <ul class="secure-list" id="secure-systems">${data.systems.map((s) => html`<li><a class="secure-row" href="${systemHref(s, chosen?.id)}">
              <span class="secure-name"><strong>${s.name}</strong></span>
              <small class="secure-about">${s.kind}</small><small class="secure-about">${s.address}</small>
              <span class="secure-tail">${environment(s.environment)}<span class="secure-chevron" aria-hidden="true">›</span></span></a></li>`)}</ul>
            <p class="secure-none" role="status" hidden>No system matches. Clear the filter or add the system.</p>`, { flush: true, count: data.systems.length })}${embedded && data.systems.length > 0 && html`<div class="actions">${add}</div>`}`;
    },
    bind(root, data, params, { embedded } = {}) {
      if (data.first) return views['secure-new'].bind(root, data, params, { embedded });
      const input = $('#secure-filter', root);
      if (input) input.oninput = () => {
        const wanted = input.value.trim().toLowerCase().split(/\s+/);
        let shown = 0;
        for (const row of root.querySelectorAll('#secure-systems > li')) {
          const text = row.textContent.toLowerCase();
          row.hidden = !wanted.every((w) => text.includes(w));
          if (!row.hidden) shown++;
        }
        $('.secure-none', root).hidden = shown > 0;
      };
    },
  };

  // ---- 1b. a system that is not known yet -----------------------------------------------------
  views['secure-new'] = {
    section: 'certificates', parent, title: 'Add a system', form: true,
    async load() {
      if (!may('manage') || api.isSample()) return { refused: true };
      return { adapters: (await load('adapters')).adapters.filter((a) => !a.capabilities.in_process) };
    },
    render: (data, { embedded } = {}) => embedded ? html`<div id="form-host"></div>` : data.refused ? html`${title('Add a system')}${panel('You can’t add a system', html`<p>Only an administrator can do this. Ask one to add it and to share it with your team.</p>`)}`
      : html`${data.first ? title(NAME, data.certificate ? html`Choose the system for <strong class="break">${data.certificate.name}</strong>.` : html`Start with the system that needs a certificate.${standalone()}`) : title('Add a system')}<div class="panel" id="form-host"></div>`,
    bind(root, data, { certificate } = {}, { embedded } = {}) {
      const host = $('#form-host', root);
      if (host) V.connections.form(host, {
        id: 'secure-system-form', submit: 'Add this system', reuse: true, adapters: data.adapters, cancel: embedded ? undefined : { href: data.first ? '#certificates' : '#secure' + keeping(certificate) },
        onSuccess(result) {
          location.hash = result.certificateCredential ? `#consumers/connections/${encodeURIComponent(result.id)}${keeping(certificate)}` : systemHref(result, certificate);
        },
      });
    },
  };

  // ---- 2. what it uses today, and the certificate it gets ---------------------------------------
  // What a person chose on a system page, kept while the page is open in this tab: going back finds it again.
  // It holds no secret.
  const drafts = new Map();
  /** The names of the places as each connection reported them in this window. The server keeps only what selects a place. */
  const reported = new Map();
  const placeOf = ({ setup, kinds }, p) => logic.placeText(kinds, p, (!p.system || p.system === setup.review.system) && reported.get(setup.connectionProfileId));

  async function systemData({ connection, host, team, setup }) {
    if (api.isSample()) return { refused: true };
    const teams = await managedTeams();
    if (!mayStart(teams)) return { refused: true };
    const saved = setup ? await load('systemSetup', { id: setup }).catch((error) => { if ([404, 403].includes(error.status)) return null; throw error; }) : null;
    const data = await systemOf({ connection, host, team, teams });
    return saved?.state === 'draft' ? { ...data, saved: { ...saved.plan, setupId: setup, version: saved.version } } : data;
  }
  async function systemOf({ connection, host, team, teams }) {
    const { adapters } = await load('adapters');
    if (teams) {
      const owner = teams.find((t) => t.id === team && t.connections?.some((c) => c.id === connection)) || teams.find((t) => t.connections?.some((c) => c.id === connection));
      if (!owner) return { missing: true };
      const { connection: c } = await api.call('checkSystemSetup', { body: { connectionProfileId: connection, ownerTeamId: owner.id, plan: { places: [], unattended: true } } });
      const adapter = adapters.find((a) => a.type === c.adapter);
      return { connection: c, adapter, name: c.name, kind: kindName(adapter), ownerTeamId: owner.id, team: owner.name, ...await managedOn(connection, adapter) };
    }
    const [{ connectionProfiles }, { hosts }] = await Promise.all([load('connectionProfiles'), hostList()]);
    const enrolled = host ? hosts.find((h) => h.id === host) : hosts.find((h) => h.connection_profile_id === connection);
    const c = connectionProfiles.find((p) => p.id === (connection || enrolled?.connection_profile_id));
    if (!c) return host && enrolled ? { waiting: enrolled } : { missing: true };
    const adapter = adapters.find((a) => a.type === c.adapter);
    if (!adapter || adapter.capabilities.in_process) return { missing: true };
    const { managed, consumers } = await managedOn(c.id, adapter);
    const agent = adapter.capabilities.async_external_actor ? enrolled : null;
    return { connection: c, adapter, name: agent?.hostname || c.name, kind: agent ? (agent.linux ? 'Linux server' : 'Windows server') : kindName(adapter), ownerTeamId: '', host: agent, managed, consumers };
  }
  async function managedOn(connectionId, adapter) {
    const [{ consumers }, { systemSetups }] = await Promise.all([load('consumers'), load('systemSetups')]);
    const own = await Promise.all(consumers.filter((c) => c.connectionProfileId === connectionId && c.adapterType === adapter.type).map((c) => load('consumer', { id: c.id })));
    return { managed: logic.managedPlaces(own, systemSetups), consumers: own };
  }

  // Ten minutes of asking, not counting the time in which the window is hidden.
  const GRANT_POLL = 5000, GRANT_ROUNDS = 120, GRANT_FAILURES = 3;
  const wait = (ms) => new Promise((done) => setTimeout(done, ms));
  /** Reads what the system uses today. Nothing is changed on it. */
  async function readSystem(data, draft, alive, step) {
    const { connection, adapter, managed } = data;
    const unread = (more) => ({ places: logic.unreadPlaces({ adapter, connection: data.host ? { host: data.host.hostname } : connection, managed, platform: platformOf(data) }), ...more });
    if (data.team) {
      const { places } = unread();
      for (const p of places) if (p.replaces) p.reason = 'Only a global administrator can set this up, because VERNIMP has to read which certificate it replaces.';
      return { state: 'team', places };
    }
    if (data.host) {
      let host = await load('hostCertificateReview', { id: data.host.id });
      let inventory = host.observations?.inventory;
      if (draft.again || !inventory?.result) {
        draft.again = true; // until the computer was read, also after leaving this page
        step('asking');
        const { jobId } = await load('inspectHost', { id: data.host.id });
        const until = clock.now() + 90e3;
        for (;;) {
          await wait(1500);
          if (!alive()) return null;
          const job = await load('job', { id: jobId });
          if (job.state === 'succeeded') break;
          if (['failed', 'needs_attention', 'cancelled'].includes(job.state)) return unread({ state: 'failed', cause: V.causes.of(job), text: job.error });
          if (clock.now() > until) return unread({ state: 'failed', text: html`${data.name} did not answer within 90 seconds.${data.host.last_seen && html` It last reported ${when(data.host.last_seen)}.`} Check that the VERNIMP agent runs there and reaches this server.` });
        }
        host = await load('hostCertificateReview', { id: data.host.id });
        inventory = host.observations?.inventory;
        draft.again = false;
      }
      const places = logic.hostPlaces({ host, adapter, consumers: data.consumers, managed });
      return { state: 'read', places, at: inventory?.observed_at, partial: logic.mailUnread(host), host };
    }
    try {
      const answer = await load('connectionInventory', { id: connection.id });
      let places = logic.connectionPlaces({ answer, adapter, connection, managed });
      reported.set(connection.id, logic.rowNames(places));
      if (!places.length) places = unread().places;
      // A place that did not name its certificate still serves one where VERNIMP connects anyway.
      const own = places.find((p) => !p.certificate?.names.length && p.controlChannel && p.check !== 'readback');
      if (own && connection.host) {
        const seen = await api.call('inspectConnectionCertificate', { body: { adapter: connection.adapter, environment: connection.environment, host: connection.host, port: connection.port, allowLoopback: connection.allowLoopback } }).catch(() => null);
        if (seen) {
          const facts = { names: seen.dnsNames || [], issuer: seen.issuer, selfSigned: !!seen.selfSigned };
          const at = own.certificate?.fingerprint;
          // The same certificate at another place of the system has the same names. Another one is left as reported.
          if (at && at === seen.fingerprint) for (const p of places) if (p.certificate?.fingerprint === at) Object.assign(p.certificate, facts, { issuer: p.certificate.issuer || seen.issuer });
          if (!at) Object.assign(own, { read: true, certificate: { fingerprint: seen.fingerprint, title: seen.dnsNames?.[0] || seen.subject, notAfter: seen.notAfter, certificateId: '', certificateName: '', ...facts } });
        }
      }
      const notice = answer.partial ? answer.cause : answer.inventory?.notice?.cause;
      return { state: 'read', places, at: new Date(clock.now()).toISOString(), partial: notice || null };
    } catch (error) {
      if (error.status === 401 || error.updateHold) throw error;
      return unread({ state: 'failed', cause: error.cause, text: words(error) });
    }
  }
  const platformOf = (data) => (data.host ? (data.host.linux ? 'linux' : 'windows') : undefined);

  const placeName = (p) => html`<strong>${p.label}</strong>${p.detail && !p.label.startsWith(p.detail) && html`<small class="break">${p.detail}</small>`}${p.note && html`<small class="break">${p.note}</small>`}`;
  const SOON = 30 * 864e5;
  /** When a certificate ends. Only one that needs attention gets a mark. */
  function ends(notAfter) {
    const state = V.ui.expiryState(notAfter);
    const left = Date.parse(notAfter) - clock.now();
    return html`<span title="${date(notAfter)}">${left <= 0 ? html`${chip('error', state.label)} ${state.text}` : left < SOON ? html`${chip('warning', 'Expires soon')} ${state.text}` : `Expires ${state.text}`}</span>`;
  }
  const certificateToday = (p, issuer) => {
    const c = p.certificate;
    if (!c) return html`<span class="muted">${p.read ? 'No certificate selected' : 'Not read'}</span>`;
    return html`<span class="break">${c.certificateName || c.title || 'Certificate without a name'}${c.names.length > 1 && !c.certificateName && html` <span class="muted">+${c.names.length - 1}</span>`}</span>
      <small class="break">${c.selfSigned ? 'Self-signed' : issuer(c.issuer, '')}</small>`;
  };
  const CHECKS = {
    target: 'Checked at the address of the connection.',
    readback: 'Cannot be seen over the network. VERNIMP reads the setting back.',
    store: 'The agent installs the certificate without changing service settings.',
  };
  const addressText = (e, sni) => html`<code>${model.addressOf(e)}</code>${sni && sni !== e.host && html` as <code class="break">${sni}</code>`}`;

  /** What the person decides about a place, and what the system has to allow there. */
  function settingsMarkup(p) {
    const allow = p.snippets.filter((s) => Object.entries(s.when || {}).every(([k, v]) => p.params[k] === v))
      .map((s) => ({ ...s, text: V.snippets.fill(s.text, p.params) })).filter((s) => s.text !== null);
    return html`${p.options.map((o) => html`<label class="secure-setting">${o.label}<select data-option="${o.name}" data-key="${p.key}">${o.values.map((v) =>
        html`<option value="${v}" ${p.params[o.name] === v && html`selected`}>${o.words?.[v] || v}</option>`)}</select></label>`)}
      ${p.secret && (may('manage') ? html`<label class="secure-setting">Password of the file<input type="password" data-secret data-key="${p.key}" autocomplete="new-password" ${p.params[p.secret] && html`placeholder="Stored"`} /></label>
        <p class="hint">The service opens the file with it. VERNIMP keeps it encrypted.</p>` : html`<p class="hint">A global administrator has to store the password of this file.</p>`)}
      ${V.snippets.markup(allow, p.key)}`;
  }

  /** Which certificate a place with several services replaces, and who uses it now. */
  function replacesText(draft, p) {
    if (!p.choices) return '';
    const website = logic.websiteBeside(draft.places, p).filter((x) => !draft.chosen.has(x.key));
    return html`${p.choices.length === 1 ? html`<p>Used now by ${list(p.replacing.services)}. All of them get the new certificate.</p>`
      : html`<fieldset class="secure-options secure-replaces"><legend>Which certificate should be replaced?</legend>
        ${p.choices.map((c) => html`<label class="secure-option"><input type="radio" name="replaces-${draft.places.indexOf(p)}" value="${c.fingerprint}" data-replaces data-key="${p.key}" ${c === p.replacing && html`checked`} />
          <span class="secure-name"><strong class="break">${c.certificate.title || 'Certificate without a name'}</strong><small class="break">Used by ${list(c.services)}</small></span>
          <span class="secure-now"><small class="break">${c.certificate.selfSigned ? 'Self-signed' : c.certificate.issuer}</small></span><span class="secure-when">${c.certificate.notAfter && ends(c.certificate.notAfter)}</span></label>`)}
        </fieldset>${p.replacing.between && html`<p class="notice">Only Exchange servers use this certificate, between each other. Normally they keep it.</p>`}`}
      ${website.length > 0 && html`<p>The website of Exchange uses this certificate too and keeps it. Tick it as well to renew both.</p>`}`;
  }

  /** What a website at several addresses needs to be said: each address has its own certificate. */
  function siteText(draft, p) {
    const others = logic.siteElsewhere(draft.places, p);
    const where = (list) => list.map(({ params }) => params.ip === '*' ? 'all other addresses' : model.addressOf({ host: params.ip, port: params.port })).join(' and ');
    const alike = logic.renewedTogether(draft.places, p);
    const ticked = others.filter((o) => draft.chosen.has(o.key) && alike.includes(o));
    const left = others.filter((o) => !draft.chosen.has(o.key));
    return html`${draft.together?.key === p.key && ticked.length > 0 && html`<p>This site uses the same certificate on ${where(ticked)}. That is ticked too. Clear it to leave it as it is.</p>`}
      ${left.length > 0 && html`<p>This site also answers on ${where(left)}, with a certificate of its own.</p>`}`;
  }

  function placeRow(draft, p, names, issuer) {
    const on = draft.chosen.has(p.key);
    const id = 'place-' + draft.places.indexOf(p);
    const problem = draft.placeErrors[p.key];
    const editing = on && p.endpoint && (draft.editing === p.key || !p.endpoint.port && !p.optional);
    return html`<li class="secure-place ${on ? 'is-on' : ''}">
      <label class="secure-pick"><input type="checkbox" id="${id}" data-place="${p.key}" ${on && html`checked`} />
        <span class="secure-name">${placeName(p)}</span>
        <span class="secure-now">${certificateToday(p, issuer)}</span>
        <span class="secure-when">${p.certificate?.notAfter && ends(p.certificate.notAfter)}</span></label>
      ${on && html`<div class="secure-check">${replacesText(draft, p)}${p.kind === 'iis' ? siteText(draft, p) : draft.together?.key === p.key && html`<p>${draft.together.others === 1 ? 'The other policy with this certificate is ticked too. Clear it' : `The other ${draft.together.others} policies with this certificate are ticked too. Clear one`} to leave it as it is.</p>`}${!p.endpoint ? html`<p>${CHECKS[p.check]}</p>`
        : editing ? html`<div class="secure-address" role="group" aria-label="Address of ${p.label}">
            <label>Address clients use<input type="text" data-address="host" data-key="${p.key}" value="${p.endpoint.host}" autocomplete="off" spellcheck="false" /></label>
            <label class="secure-port">Port<input type="text" inputmode="numeric" data-address="port" data-key="${p.key}" value="${p.endpoint.port || ''}" autocomplete="off" /></label></div>
            <p class="hint">After the change VERNIMP connects here and looks at the certificate.</p>`
        : html`<p>${p.endpoint.port ? html`Checked at ${addressText(p.endpoint, logic.serverName(draft, p, names))}` : 'VERNIMP does not know the address, so it cannot check this place.'}
            <button type="button" class="link" data-edit-address="${p.key}">${p.endpoint.port ? 'Change' : 'Enter it'}<span class="visually-hidden"> the address for ${p.label}</span></button></p>`}
        ${settingsMarkup(p)}
        ${problem && html`<p class="error-text" role="alert">${problem.text}</p>${problem.use && html`<div class="actions"><button type="button" data-use-address="${problem.use}" data-key="${p.key}">Use ${problem.use}</button></div>`}
          ${problem.allow ? html`<div class="actions"><button type="button" data-allow-address="${p.key}">Allow this address…</button></div><div class="secure-allow" data-allow-review tabindex="-1" hidden></div>`
            : problem.link && html`<div class="actions">${linkButton(problem.link.label, problem.link.href)}</div>`}
          ${problem.again && html`<div class="actions">${button('Try again', { type: 'submit' })}</div>`}`}</div>`}
    </li>`;
  }

  const asSentence = (text) => String(text).replace(/^./, (c) => c.toUpperCase()).replace(/\.*$/, '.');
  /** Why a place was refused and, if the server knows a way out, the address that works. */
  function placeProblem(problem, place, address) {
    if (problem.code === 'endpoint_not_allowed' && problem.evidence?.reason === 'unresolved')
      return { text: `VERNIMP does not find ${place.endpoint.host} in DNS, so it could not check the result. Enter an address it can reach.`, use: address && address !== place.endpoint.host ? address : '' };
    const step = V.causes.CODES[problem.code]?.step?.({ code: problem.code, evidence: problem.evidence }, {});
    const outside = problem.code === 'endpoint_not_allowed' && problem.evidence?.reason === 'outside' && may('manage') && !V.ui.inTenant();
    return { text: asSentence(problem.message), link: step?.href && step, again: step?.want === 'retry', allow: outside };
  }

  /** The cause with the system under the name the person gave it, and its address said once. */
  function named(cause, name) {
    if (!cause?.summary || !/^The system /.test(cause.summary)) return cause;
    const evidence = { ...cause.evidence };
    if (cause.summary.includes(evidence.endpoint)) delete evidence.endpoint;
    return { ...cause, summary: cause.summary.replace('The system', () => name), evidence };
  }

  const retiredGrantMarkup = (data) => html`<p class="muted">Permissions on ${data.name} changed, so the earlier commands are hidden.</p>`;
  /** What an administrator runs on the computer to allow a place. The console only shows it: the consent is given there. */
  function grantMarkup(data, draft, p) {
    if (draft.follow?.stale) return html`<div class="secure-grant">${retiredGrantMarkup(data)}</div>`;
    const { commands, wide, review, silent } = p.access;
    const command = (text) => html`<div class="host-command"><pre class="update-command">${text}</pre>${button(html`Copy<span class="visually-hidden"> the command for ${p.label}</span>`, { action: 'copy-snippet' })}</div>`;
    return html`<div class="secure-grant">
      ${commands.length > 0 && html`<p>To allow it, an administrator runs this on ${data.name}${wide ? `. ${wide}` : ':'}</p>${commands.map(command)}`}
      ${review && html`<p>${review}</p>${command(V.hostInventory.LINUX_STATUS)}`}
      ${silent && html`<p>${data.name} does not report this change by itself. ${!draft.follow?.stopped && button(html`Read again<span class="visually-hidden"> after the change for ${p.label}</span>`, { action: 'secure-read', tone: 'link' })}</p>`}</div>`;
  }
  const readLineMarkup = (draft, followStopped) => html`Read ${when(draft.read.at)}.${!followStopped && html` ${button('Read again', { action: 'secure-read', tone: 'link' })}`}`;
  const blockedHere = (data, p) => !!data.host && !p.managed && !!(p.reason || !p.kind);
  const windowsStopped = (data) => !data.host.linux && data.host.windows_role_report === 'blocked';
  /** Only somebody at the computer can open this place. */
  const needsGrant = (data, p) => blockedHere(data, p) && (p.access?.commands.length > 0 || !!p.access?.review || windowsStopped(data));
  /** The agent reports it as soon as it is done, so the page can wait for it. */
  const waitsForGrant = (data, p) => blockedHere(data, p) && (!!p.access?.reported || windowsStopped(data));
  /** What the page does about it now. It promises nothing after it stopped asking. */
  const followMarkup = (data, draft) => draft.follow?.stopped ? html`<p>${draft.follow.stopped}</p><div class="actions">${button('Read again', { action: 'secure-read' })}</div>`
    : draft.follow?.held ? `${data.name} reported a change. The list changes when you have finished your entry.`
    : `Waiting until ${data.name} reports that a place is allowed. The list then changes by itself.`;
  const isReading = (draft) => ['none', 'reading', 'asking'].includes(draft.read.state);
  function placesMarkup(data, draft, names) {
    const { read } = draft;
    if (isReading(draft)) return html`<p class="secure-wait" role="status">${read.state === 'asking' ? html`Waiting for ${data.name} to report its services. This can take a minute.${data.host?.last_seen && html` It last reported ${when(data.host.last_seen)}.`}` : html`Reading which certificates ${data.name} uses…`}</p>`;
    const open = draft.places.filter((p) => !p.managed && !p.reason && p.kind);
    const managed = draft.places.filter((p) => p.managed && !p.managed.unfinished);
    const issuer = V.ui.issuers(open.map((p) => p.certificate?.issuer));
    const unfinished = draft.places.filter((p) => p.managed?.unfinished);
    const blocked = draft.places.filter((p) => !p.managed && (p.reason || !p.kind));
    const grants = blocked.filter((p) => needsGrant(data, p));
    const followStopped = grants.some((p) => waitsForGrant(data, p)) && !!draft.follow?.stopped;
    const kinds = read.state === 'failed' && read.cause && !draft.manual ? [] : logic.fillInKinds({ adapter: data.adapter, platform: platformOf(data) });
    const failed = read.state === 'failed';
    const credential = read.cause?.code === 'credential_rejected';
    const repair = failed && credential && may('manage') && button('Replace credential…',
      { action: 'replace-connection', data: { id: data.connection.id, name: data.connection.name, format: data.adapter.connection ? 'json' : 'token' }, tone: 'primary' });
    // The content of the page if nothing can be chosen yet, otherwise what is left.
    const blockedMarkup = html`${blocked.length > 0 && html`<details class="secure-more" data-detail="secure-blocked" ${!open.length && html`open`}><summary>${count(blocked.length, 'place')} VERNIMP cannot change${grants.length > 0 && ' yet'}</summary>
          <ul class="secure-list">${[...grants, ...blocked.filter((p) => !grants.includes(p))].map((p) => html`<li class="secure-row"><div class="secure-name">${placeName(p)}<small>${p.reason}</small>${p.access && needsGrant(data, p) && grantMarkup(data, draft, p)}</div></li>`)}</ul></details>`}
        ${grants.some((p) => waitsForGrant(data, p)) && html`<div class="secure-wait" id="secure-follow" role="status">${followMarkup(data, draft)}</div>`}`;
    return html`
      ${failed && draft.manual && html`<p class="notice">${data.name} could not be read, so this list may be incomplete. ${button('Read again', { action: 'secure-read', tone: 'link' })}</p>`}
      ${failed && !draft.manual && html`<div class="secure-cause">${V.causes.block(named(read.cause, data.name), { text: read.text, step: !repair, here: location.hash, retry: '' })}
        ${repair && html`<p>The system is saved. VERNIMP reads it again with the new credential.</p>`}
        <div class="actions">${repair}${!repair && button('Read again', { action: 'secure-read', tone: 'primary' })}${!repair && open.length > 0 && button('Choose the place myself', { action: 'secure-manual' })}</div></div>`}
      ${read.state === 'team' && html`<p class="secure-note">Only a global administrator can read what this system uses, because other teams may use it too. Choose the place yourself.</p>`}
      ${read.partial && html`<p class="notice">Some places could not be read. ${read.partial.summary || ''}</p>`}
      ${(!failed || draft.manual) && html`
        ${unfinished.length > 0 && html`<p class="secure-label">Not finished</p><ul class="secure-list">${unfinished.map((p) => { const s = p.managed.unfinished; return html`<li><a class="secure-row" href="${s.id ? setupHref(s.id) : '#certificates/' + encodeURIComponent(p.managed.certificateId)}">
          <span class="secure-name">${placeName(p)}<small>${p.managed.certificateName} was not delivered here yet</small></span><span class="secure-tail">${s.id && chip(...setupState(s))}<span class="secure-go">Continue</span></span></a></li>`; })}</ul>`}
        ${open.length > 0 ? html`<ul class="secure-places" aria-label="Places on ${data.name}">${open.map((p) => placeRow(draft, p, names, issuer))}</ul>`
          : !unfinished.length && (!kinds.length || managed.length) ? html`<p class="secure-note"><strong>${managed.length ? 'VERNIMP already renews every certificate it found here.' : 'No place for a certificate was found.'}</strong></p>` : ''}
        ${!open.length && blockedMarkup}
        ${kinds.length > 0 && typedPlaceMarkup(data, draft, kinds, open.length === 0 && !grants.length)}
        ${managed.length > 0 && html`<details class="secure-more" data-detail="secure-managed"><summary>${count(managed.length, 'place')} VERNIMP already renews</summary>
          <ul class="secure-list">${managed.map((p) => html`<li><a class="secure-row" href="#certificates/${encodeURIComponent(p.managed.certificateId)}"><span class="secure-name">${placeName(p)}</span><span class="secure-tail">${p.managed.certificateName}</span></a></li>`)}</ul></details>`}
        ${open.length > 0 && blockedMarkup}`}
      ${read.at && html`<p class="secure-read">${readLineMarkup(draft, followStopped)}</p>`}`;
  }

  const fieldOf = (kind, param) => {
    const { label, hint } = kind.choice ? { label: kind.choice.field, hint: kind.choice.hint } : V.bindingField?.(kind.kind, param) || {};
    return { label: label || param.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase()), hint };
  };
  const typedKind = (draft, kinds) => kinds.find((k) => k.id === draft.typedKind || k.kind === draft.typedKind) || (kinds.length === 1 || kinds[0]?.choice ? kinds[0] : null);
  function typedPlaceMarkup(data, draft, kinds, open) {
    const kind = typedKind(draft, kinds);
    const units = kind?.params.includes('unit') && data.host?.linux && V.bindingUnits(kind.kind, data.host.linux);
    const field = (p) => {
      const { label, hint } = fieldOf(kind, p);
      return html`<label>${label}${p === 'unit' && units ? html`<select data-typed-param="${p}">${units.length > 1 && html`<option value="">Choose…</option>`}${units.map((u) => html`<option value="${u}">${u}</option>`)}</select>`
        : html`<input type="text" data-typed-param="${p}" autocomplete="off" spellcheck="false" />${hint && html`<small>${hint}</small>`}`}</label>`;
    };
    const place = kind?.params.filter((p) => p !== logic.secretOf(kind)) || [];
    const optional = place.filter((p) => kind.optional_params?.includes(p));
    return html`<details class="secure-more" data-detail="secure-typed" ${(open || draft.typedOpen) && html`open`}><summary>${kinds[0].choice?.label || 'The place is not listed'}</summary>
      <div class="secure-typed">
        ${kinds.length > 1 && html`<label>What is it?<select data-typed-kind>${!kinds[0].choice && html`<option value="">Choose…</option>`}${kinds.map((k) => html`<option value="${k.id}" ${k === kind && html`selected`}>${k.choice?.label || logic.placeWords(k).label}</option>`)}</select></label>`}
        ${kind && (units && !units.length ? html`<p class="hint">${data.name} allows no service for this yet. ${linkButton('Open the server', '#hosts/' + encodeURIComponent(data.host.id))}</p>`
          : html`${place.filter((p) => !optional.includes(p)).map(field)}
          ${optional.length > 0 && html`<details data-detail="secure-typed-more"><summary>Owner and other settings</summary><div class="secure-typed">${optional.map(field)}</div></details>`}
          <div class="actions">${button('Add this place', { action: 'secure-add-place' })}</div><p class="error-text" id="typed-error" role="alert"></p>`)}
      </div></details>`;
  }

  function existingChoice(draft, c) {
    return html`<label class="secure-option"><input type="radio" name="secure-certificate" value="${c.id}" ${draft.certificateId === c.id && html`checked`} />
      <span class="secure-name"><strong>Use “${c.name}”</strong><small class="break">${c.names.slice(0, 3).join(', ')}${c.names.length > 3 && ` +${c.names.length - 3}`}</small>${c.lacks?.length > 0 && html`<small class="secure-bad">Does not cover ${list(c.lacks)}</small>`}</span>
      <span class="secure-now"><small>${c.signedByHand ? 'Signed by hand' : c.issuer}</small></span><span class="secure-when">${mode(c.issuerEnvironment === 'production' ? c.environment : c.issuerEnvironment)} ${c.notAfter ? ends(c.notAfter) : 'Not ordered yet'}</span></label>`;
  }

  /** Whether the chosen authority checks names through DNS. */
  const byDNS = (draft) => draft.check?.cas.find((c) => c.id === (draft.caProfileId || draft.check.caProfileId))?.needsDns !== false;

  function nameRow(draft, n) {
    const status = draft.status?.[n.name];
    const id = 'name-' + draft.names.indexOf(n);
    return html`<li><label class="secure-dns"><input type="checkbox" data-name="${n.name}" ${n.on && html`checked`} aria-describedby="${id}" />
      <span class="break">${n.name}</span></label>
      <small id="${id}" class="${n.on && status && !status.ok && !status.unchecked ? 'secure-bad' : 'muted'}">${!status ? (draft.checking ? 'Checking…' : '')
        : status.beyondTeam ? `${status.reason}. An administrator can allow it in the settings of the team.` : status.choices && !status.ok && !status.dnsProfileId ? 'Choose the DNS provider for it below.' : status.ok ? (status.dnsProfile ? `Validated through ${status.dnsProfile}` : 'Needs no DNS validation') : status.unchecked ? status.reason && `Could not be checked now: ${status.reason}` : byDNS(draft) ? `Cannot be validated: ${status.reason}.` : `${status.reason}.`}</small></li>`;
  }

  /** Folded, because the first answer is right for most. An answer that is not possible stays in sight and says why. */
  function keyChoice(data, draft) {
    const { possible, reason } = draft.check.keyChoice || {};
    const there = draft.keyOn === 'computer';
    return html`<details class="secure-more break" data-detail="secure-key" ${there && html`open`}><summary>Private key: made ${there ? html`on ${data.name}` : 'by VERNIMP'}</summary>
      <fieldset class="secure-options"><legend class="secure-label">Where is the private key made?</legend>
        <label class="secure-option"><input type="radio" name="secure-key" value="vernimp" ${!possible && html`aria-describedby="secure-key-more"`} ${!there && html`checked`} /><span class="secure-name"><strong>By VERNIMP</strong><small>You can use the certificate on several systems.</small></span></label>
        <label class="secure-option"><input type="radio" name="secure-key" value="computer" aria-describedby="secure-key-more" ${there && html`checked`} ${!possible && html`disabled`} /><span class="secure-name"><strong>On ${data.name}</strong><small>The key never leaves this computer.</small></span></label>
      </fieldset>
      <p class="secure-note" id="secure-key-more">${!possible ? reason : there && `VERNIMP cannot download or back up this key, and no other system can use it. If ${data.name} is lost, order a new certificate.`}</p></details>`;
  }

  function certificateMarkup(data, draft) {
    const check = draft.check;
    if (!check && !draft.checkError) return html`<p class="secure-wait" role="status">Looking for a certificate that fits…</p>`;
    if (!check) return html`<p class="error-text" role="alert">${draft.checkError}</p><div class="actions">${button('Try again', { action: 'secure-check' })}</div>`;
    const existing = check.existing;
    const fresh = !draft.certificateId;
    const ca = check.cas.find((c) => c.id === (draft.caProfileId || check.caProfileId));
    const noDNS = fresh && ca?.needsDns && draft.names.some((n) => n.on) && draft.names.filter((n) => n.on).every((n) => draft.status?.[n.name] && !draft.status[n.name].ok && !draft.status[n.name].unchecked && !draft.status[n.name].choices && !draft.status[n.name].beyondTeam);
    // Only if VERNIMP cannot tell which of several providers to use, or two of them do not fit together.
    const providers = [...new Map(draft.names.filter((n) => n.on && draft.status?.[n.name]?.choices).map((n) => [draft.status[n.name].zone, draft.status[n.name]])).values()];
    const caField = check.cas.length === 0 ? html`<p class="notice">No certificate authority is ready. ${may('manage') ? html`<a href="#settings/ca/new">Add a certificate authority</a> and come back; your choice stays here.` : 'Ask an administrator to give your team one.'}</p>`
      : check.cas.length === 1 ? html`<p class="secure-ca">Issued by <strong>${ca?.name || check.cas[0].name}</strong> ${mode(check.cas[0].environment)}${draft.unsuitable && may('manage') && html`<br><a href="#settings/ca/new">Add another certificate authority</a>`}</p>`
      : html`<label class="secure-ca">Issued by<select data-ca>${!ca && html`<option value="">Choose…</option>`}${check.cas.map((c) => html`<option value="${c.id}" ${c === ca && html`selected`}>${c.name}${c.environment !== 'production' && ` (${V.ui.ENVIRONMENTS[c.environment]})`}</option>`)}</select></label>`;
    const form = html`<div class="secure-new">
        <p class="secure-label" id="secure-names-label">Names in the certificate</p>
        ${draft.names.length > 0 ? html`<ul class="secure-names" aria-labelledby="secure-names-label">${draft.names.map((n) => nameRow(draft, n))}</ul>` : html`<p class="muted">The system showed no name. Enter the name people type to reach it.</p>`}
        <div class="secure-add-name"><input type="text" id="secure-name" aria-label="Another name" placeholder="${draft.names.length ? 'Another name' : 'www.example.com'}" autocomplete="off" autocapitalize="off" spellcheck="false" /><button type="button" data-add-name>Add name</button></div>
        ${draft.places.some((p) => draft.chosen.has(p.key) && p.certificate?.moreNames) && html`<p class="notice">The certificate in use has more names than ${data.name} reported. Compare them before you go on, and add what is missing.</p>`}
        ${mailMarkup(draft)}
        <p class="error-text" id="secure-name-error" role="alert"></p>
        ${noDNS && html`<p class="notice">${may('manage') ? html`Enter another name, or <a href="#settings/dns/new">add a DNS provider</a> for ${draft.names.find((n) => n.on).name} and come back. Your choice stays here.` : `Enter another name, or ask an administrator to give your team the DNS provider for ${draft.names.find((n) => n.on).name}.`}</p>`}
        ${providers.map((s) => html`<label class="secure-ca">DNS provider for ${s.zone}<select data-dns="${s.zone}">${!s.dnsProfileId && html`<option value="">Choose…</option>`}${s.choices.map((c) => html`<option value="${c.id}" ${c.id === s.dnsProfileId && html`selected`}>${c.name}</option>`)}</select></label>`)}
        ${caField}
        ${ca && ca.environment !== 'production' && html`<p class="hint">${ca.environment === 'staging' ? 'A trial certificate. A browser accepts it only if it trusts this authority. Use it to see that everything works, then change the authority.' : 'For the lab only. Other computers may not trust it.'}</p>`}
        ${keyChoice(data, draft)}
      </div>`;
    const hidden = check.keyChoice?.hidden && html`<p class="secure-note break" data-hidden-keys>Some matching certificates are hidden because their keys were made on this computer. ${check.keyChoice.reason}</p>`;
    if (!existing.length) return html`${hidden}${form}`;
    const [shown, rest] = [existing.slice(0, 3), existing.slice(3)];
    return html`${hidden}<fieldset class="secure-options"><legend class="visually-hidden">Certificate</legend>
      ${shown.map((c) => existingChoice(draft, c))}
      ${rest.length > 0 && html`<details class="secure-more" data-detail="secure-existing" ${rest.some((c) => c.id === draft.certificateId) && html`open`}><summary>${rest.length} more that fit</summary>${rest.map((c) => existingChoice(draft, c))}</details>`}
      <label class="secure-option"><input type="radio" name="secure-certificate" value="" ${fresh && html`checked`} /><span class="secure-name"><strong>New certificate</strong></span></label>
      </fieldset>${fresh && form}`;
  }

  /** Who signs in through a network policy checks the certificate. VERNIMP cannot see that, so it is said where the certificate is chosen. */
  function signInMarkup(draft) {
    const policies = draft.places.filter((p) => p.kind === 'nps' && draft.chosen.has(p.key));
    if (!policies.length) return '';
    const seen = policies.map((p) => p.certificate).filter(Boolean);
    const once = (values) => [...new Set(values.filter(Boolean))];
    const issuers = once(seen.map((c) => !c.selfSigned && c.issuer));
    const names = once(seen.map((c) => c.names[0]));
    const next = draft.certificateId && draft.check?.existing.find((c) => c.id === draft.certificateId)?.issuerName;
    const left = logic.otherIssuers(seen, next);
    return html`<div class="notice"><p><strong>Devices check this certificate when they sign in.</strong> They must trust the authority of the new one and accept its name. Otherwise they lose Wi-Fi, VPN or wired access.</p>
      ${(issuers.length > 0 || names.length > 0) && html`<p>In use now${names.length > 0 && html`: <span class="break">${list(names)}</span>`}${issuers.length > 0 && html`, issued by <span class="break">${list(issuers)}</span>`}.</p>`}
      ${left.length > 0 && html`<p>The issuer changes from <span class="break">${list(left)}</span> to <span class="break">${next}</span>. Give the devices the root certificate of the new issuer first.</p>`}</div>`;
  }

  /** Exchange picks the certificate of a connector itself, by its exact name. That decides whether a delivery can work, so it is said where the certificate is chosen. */
  function mailMarkup(draft) {
    const p = draft.places.find((x) => x.replacing && draft.chosen.has(x.key));
    if (!p) return '';
    const chosen = draft.certificateId && draft.check?.existing.find((c) => c.id === draft.certificateId);
    const names = chosenNames(draft), ca = !draft.certificateId && draft.check?.cas.find((c) => c.id === (draft.caProfileId || draft.check.caProfileId));
    const loose = logic.onlyByWildcard(names, (p.certificate?.names || []).filter((n) => n.includes('.') && !n.startsWith('*.')));
    // A name goes into a command only after it was checked, as those of an existing certificate were.
    return html`${namedMarkup(p.replacing.named, names.map((n) => chosen || draft.status?.[n]?.ok ? n : ''), { acme: chosen ? chosen.acme : ca?.source === 'acme', issuer: chosen ? chosen.issuer : ca?.name })}
      <div class="notice"><p><strong>Exchange looks for the exact name of each connector.</strong> A wildcard counts only for IMAP and POP. Keep every name that a connector uses.</p>
      ${loose.length > 0 && html`<p>${chosen ? html`“${chosen.name}”` : 'The new certificate'} has <span class="break">${list(loose)}</span> only through a wildcard. If a connector needs ${loose.length === 1 ? 'that name' : 'one of these names'}, the agent changes nothing and says which one.</p>`}</div>`;
  }

  /**
   * Connectors that name their certificate by issuer and subject. VERNIMP does not write to them, so a person needs to
   * know before the first delivery what stops it, and the commands that take the name out.
   */
  function namedMarkup(named, names, { acme, issuer, newName } = {}) {
    if (!named.length) return '';
    const words = V.hostInventory.mailWords, one = named.length === 1;
    // Between single quotes PowerShell reads every character as it is, except a quote. Neither pattern has room for one.
    const id = (s) => /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(s.id) ? s.id : '<Guid>';
    // With several names only the administrator knows which one belongs to the connector.
    const exact = names.filter((n) => !n.startsWith('*.'));
    const fqdn = exact.length === 1 && exact[0].length < 254 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i.test(exact[0]) ? exact[0] : '<name in the certificate>';
    const has = (kind) => named.some((s) => (s.kind === 'send') === kind);
    const show = ' | Where-Object TlsCertificateName | Format-List Name,Guid,Fqdn,TlsCertificateName';
    const steps = [{ title: `See what ${one ? 'it names' : 'they name'} now`, text: [has(false) && 'Get-ReceiveConnector -Server $env:COMPUTERNAME' + show, has(true) && 'Get-SendConnector' + show].filter(Boolean).join('\n') },
      ...named.map((s) => s.kind === 'send'
        ? { title: `Remove the name from ${words(s)}`, text: `Set-SendConnector -Identity '${id(s)}' -Fqdn '${fqdn}' -TlsCertificateName $null`, hint: 'It gives other servers the name after -Fqdn. The change counts for every server that uses the connector.' }
        : { title: `Remove the name from ${words(s)}`, text: `Set-ReceiveConnector -Identity '${id(s)}' -TlsCertificateName $null` })];
    return html`<div class="notice"><p class="break"><strong>${one ? 'A connector names its' : `${named.length} connectors name their`} certificate by issuer and subject:</strong> ${list(named.map(words))}.</p>
      <p>VERNIMP does not change connectors. If the new certificate has another issuer or subject, the agent refuses it and changes nothing.${newName && html` <span class="break">The new one has the subject <code>${newName.subject || 'empty'}</code> and the issuer <code>${newName.issuer}</code>.</span>`}</p>
      ${acme && html`<p>${issuer || 'This authority'} can change its issuer at any renewal. VERNIMP cannot renew this server by itself while a connector names an issuer.</p>`}
      <details class="snippet" data-detail="named-connectors"><summary>Remove the ${one ? 'name from the connector' : 'names from the connectors'}</summary>
        <p class="hint">An Exchange administrator runs ${one ? 'this' : 'these'} in the Exchange Management Shell. Exchange then looks for the FQDN of the connector, which has to be in the certificate.</p>
        ${V.causes.commands(steps)}</details>
      <p>In a hybrid deployment with Exchange Online, keep the name: install the new certificate and choose it in the Hybrid Configuration Wizard instead.</p></div>`;
  }

  const chosenNames = (draft) => draft.certificateId ? draft.check?.existing.find((c) => c.id === draft.certificateId)?.names || [] : draft.names.filter((n) => n.on).map((n) => n.name);

  views['secure-system'] = {
    section: 'certificates', parent,
    title: (d) => d.name || NAME,
    load: systemData,
    // The page is a form: only the person's own action draws it again.
    holdRefresh: () => true,
    render(data) {
      if (data.refused) return refusal();
      if (data.missing) return html`${title('System not found', 'It was removed, or your team may not use it.', linkButton('Choose a system', '#secure', 'primary'))}`;
      if (data.waiting) return html`${title(data.waiting.hostname, 'This server is not confirmed yet.', linkButton('Confirm this server', '#hosts/' + encodeURIComponent(data.waiting.id), 'primary'))}`;
      const c = data.connection;
      return html`${title(html`Add a certificate to ${data.name}`, html`<span class="secure-facts"><span>${data.kind}</span>${c.host && !data.adapter.capabilities.async_external_actor && html`<span><code>${model.addressOf(c)}</code></span>`}${data.team && html`<span>${data.team}</span>`}${environment(c.environment)}</span>`)}
        <form id="secure-form" novalidate aria-label="Add a certificate to ${data.name}">
          ${panel('Which places get the certificate?', html`<div id="secure-places"></div>`, { id: 'secure-places-title' })}
          <div id="secure-certificate" hidden>${panel('Which certificate should it use?', html`<div id="secure-certificate-body"></div>`, { id: 'secure-certificate-title' })}</div>
          <p class="error-text" id="secure-error" role="alert" tabindex="-1"></p>
          <div class="actions secure-submit" id="secure-submit" hidden><button type="submit" class="primary">Review</button></div>
        </form>`;
    },
    bind(root, data, params) {
      const form = $('#secure-form', root);
      if (!form) return;
      const key = `${data.connection.id} ${data.ownerTeamId}`;
      const target = data.host ? { host: data.host.hostname } : data.connection;
      const draft = logic.draftOf(drafts.get(key), data.saved, { adapter: data.adapter, platform: platformOf(data), connection: target, managed: data.managed });
      drafts.set(key, draft);
      const alive = () => form.isConnected && drafts.get(key) === draft;
      const body = (plan) => ({ connectionProfileId: data.connection.id, ...(data.ownerTeamId ? { ownerTeamId: data.ownerTeamId } : {}), plan });
      const chosen = () => draft.places.filter((p) => draft.chosen.has(p.key));
      // What the link chooses counts once, also in a page that was open before. After that the person decides.
      const link = [params.place, params.certificate, params.consumer, params.names].flat().filter(Boolean).join(' ');
      const arrives = () => link && link !== draft.link;

      // What the person cleared is never ticked for them again.
      draft.cleared ||= new Set();
      const secretField = (key) => `[data-secret][data-key="${CSS.escape(key)}"]`;
      const left = new Map();
      /** Draws one part again and leaves focus where it was. */
      function part(selector, markup) {
        const host = $(selector, root);
        const active = host.contains(document.activeElement) ? document.activeElement : null;
        const find = active && ['data-place', 'data-name', 'data-address', 'data-ca', 'data-dns', 'data-typed-kind', 'data-typed-param', 'data-option', 'data-secret', 'id', 'value'].filter((n) => active.hasAttribute(n))
          .map((n) => `[${n}="${CSS.escape(active.getAttribute(n))}"]` + (active.dataset.key ? `[data-key="${CSS.escape(active.dataset.key)}"]` : ''))[0];
        // What was typed outlives the seconds in which the list is read again. A password does not.
        if (isReading(draft)) for (const i of host.querySelectorAll('input[data-typed-param]')) if (i.value) { left.set(i.dataset.typedParam, i.value); draft.typedOpen = true; }
        const typed = [...host.querySelectorAll('[data-typed-param], [data-secret], #secure-name')].map((i) => [i.id ? '#' + i.id : i.dataset.typedParam ? `[data-typed-param="${i.dataset.typedParam}"]` : secretField(i.dataset.key), i.value]);
        const open = [...host.querySelectorAll('details[data-detail]')].map((d) => [d.dataset.detail, d.open]);
        put(host, markup);
        for (const [at, value] of typed) { const i = host.querySelector(at); if (i && value) i.value = value; }
        for (const [name, value] of left) { const i = host.querySelector(`input[data-typed-param="${name}"]`); if (i) { i.value = value; left.delete(name); } }
        for (const [name, was] of open) { const d = host.querySelector(`details[data-detail="${CSS.escape(name)}"]`); if (d) d.open = was; }
        if (find) host.querySelector(find)?.focus({ preventScroll: true });
      }
      const drawPlaces = () => part('#secure-places', placesMarkup(data, draft, chosenNames(draft)));
      function draw() {
        drawPlaces();
        const any = !isReading(draft) && draft.chosen.size > 0;
        $('#secure-certificate', root).hidden = !any;
        // The way on stays in sight: without a place it says what is missing.
        const unread = draft.read.state === 'failed' && !draft.manual;
        $('#secure-submit', root).hidden = !any && (isReading(draft) || unread || !draft.places.some((p) => !p.managed && !p.reason && p.kind));
        const head = $('#secure-places', root).closest('.panel')?.querySelector('h2');
        if (head) head.textContent = unread ? `${data.name} could not be read` : 'Which places get the certificate?';
        if (any) part('#secure-certificate-body', html`${certificateMarkup(data, draft)}${signInMarkup(draft)}${draft.certificateId && mailMarkup(draft)}`);
        $('#secure-error', root).textContent = draft.error;
        $('#secure-submit button', root).classList.add('primary');
      }

      // The names follow the chosen places until the person changes one of them. A saved plan has its names already.
      function followNames(on = true) {
        const wanted = logic.wantedNames(chosen(), target);
        const kept = draft.names.filter((n) => n.typed || wanted.includes(n.name));
        for (const name of wanted) if (!kept.some((n) => n.name === name)) kept.push({ name, on, touched: !on });
        draft.names = kept;
      }
      const checkPlan = () => ({ ...logic.planOf({ ...draft, certificateId: '', keyOn: '' }, {}), places: [], dnsProfileIds: draft.saved?.dnsProfileIds || [], caProfileId: draft.caProfileId || undefined });
      async function recheck() {
        const sequence = ++draft.sequence;
        draft.checking = true;
        draft.checkError = '';
        draw();
        try {
          // A service can rule out a computer key even before it has an address.
          const ask = () => api.call('checkSystemSetup', { body: { ...body(checkPlan()), dnsChoices: draft.dns || {}, placeKinds: [...new Set(chosen().map((p) => p.kind))] } });
          let check = await ask();
          if (sequence !== draft.sequence || !alive()) return;
          draft.status = { ...draft.status, ...Object.fromEntries(check.names.map((n) => [n.name, n])) };
          // A name found on the system that nothing here can validate is left out, and says so. Never all of them.
          const bad = draft.names.filter((n) => n.on && !n.typed && !n.touched && draft.status[n.name] && !draft.status[n.name].ok && !draft.status[n.name].unchecked && !draft.status[n.name].choices);
          if (bad.length && draft.names.some((n) => n.on && !bad.includes(n))) {
            for (const n of bad) n.on = false;
            check = await ask();
            if (sequence !== draft.sequence || !alive()) return;
          }
          // The person came with this certificate, so it is offered in any case, with what it lacks.
          if (draft.wantedCertificate && !check.existing.some((c) => c.id === draft.wantedCertificate)) {
            const c = await load('certificate', { id: draft.wantedCertificate }).catch(() => null);
            if (sequence !== draft.sequence || !alive()) return;
            if (c && !c.archived && !c.deleted && !(c.keyComputer && check.keyChoice?.possible === false)) check.existing.unshift({ ...c, issuer: c.caProfile, issuerEnvironment: c.environment, signedByHand: c.renewalSource === 'manual', lacks: draft.names.filter((n) => n.on && !c.names.some((have) => logic.covers(have, n.name))).map((n) => n.name) });
          }
          draft.check = check;
          // Something that fits already comes first, until the person decides otherwise.
          const fits = (id) => check.existing.some((c) => c.id === id);
          if (draft.wantedCertificate && fits(draft.wantedCertificate)) draft.certificateId = draft.wantedCertificate;
          else if (draft.certificateId === null || (draft.certificateId && !fits(draft.certificateId)) || (!draft.decided && !draft.names.some((n) => n.typed)))
            draft.certificateId = draft.decided ? '' : fits(draft.certificateId) ? draft.certificateId : check.certificateId;
          // Exchange does not take a wildcard for a connector, so that one is only a choice and never the suggestion.
          const mail = !draft.decided && !draft.wantedCertificate && chosen().find((p) => p.replacing);
          if (mail && draft.certificateId && logic.onlyByWildcard(check.existing.find((c) => c.id === draft.certificateId)?.names || [], mail.certificate.names).length) draft.certificateId = '';
        } catch (error) {
          if (sequence !== draft.sequence || !alive() || error.status === 401) return;
          draft.checkError = words(error);
        }
        draft.checking = false;
        draw();
      }
      function choose(changed) {
        draft.error = '';
        if (changed) followNames();
        if (draft.chosen.size) recheck();
        else draw();
      }

      async function read() {
        const run = ++draft.sequence;
        follower++;
        draft.follow = null;
        draft.read = { state: 'reading' };
        draw();
        let result;
        try {
          result = await readSystem(data, draft, () => alive() && run === draft.sequence, (state) => { draft.read = { state }; if (alive()) draw(); });
        } catch (error) {
          if (error.status === 401) return;
          result = { state: 'failed', text: words(error), places: [] };
        }
        if (!result || run !== draft.sequence) return;
        if (result.host && data.host) data.host = { ...data.host, linux: result.host.linux, windows_role_report: result.host.windows_role_report };
        take(result);
        if (draft.saved && !arrives()) followNames(false);
        else preselect();
        if (alive()) choose(true);
        followGrants();
      }
      /** What the computer allows, as its agent reported it. The commands of the places hold only for that. */
      const reported = (host) => JSON.stringify([host?.linux || null, host?.windows_role_report || '']);
      function take(result) {
        draft.scope = reported(data.host);
        logic.takeRead(draft, logic.withWaiting(logic.order(result.places, clock.now()), data.consumers));
        draft.read = { state: result.state, at: result.at, cause: result.cause, text: result.text, partial: result.partial };
      }

      /** The focus is nowhere: what had it was drawn again. */
      const adrift = () => [document.body, document.querySelector('main')].includes(document.activeElement);
      let submitting = false;
      /** Nobody is in the middle of something that a new list would disturb. */
      const undisturbed = () => !document.hidden && !submitting && !form.querySelector('[inert], [data-allow-review]:not([hidden])');
      const TYPED = 'input:not([type=checkbox], [type=radio]), select, textarea';
      const entering = () => form.contains(document.activeElement) && document.activeElement.matches(TYPED)
        || [...form.querySelectorAll('input[data-typed-param], [data-secret], #secure-name')].some((i) => i.value)
        || [...form.querySelectorAll('[data-address]')].some((i) => i.value.trim() !== String(draft.places.find((p) => p.key === i.dataset.key)?.endpoint?.[i.dataset.address] ?? ''));
      // The agent reports with every contact what is allowed on its computer. After a change the computer is read again,
      // behind the list that is shown. The new list is taken over in one step, at a moment that disturbs nobody.
      let follower = 0;
      async function followGrants() {
        const mine = ++follower;
        const waits = () => mine === follower && alive() && draft.read.state === 'read' && draft.places.some((p) => waitsForGrant(data, p));
        const say = (follow) => {
          draft.follow = follow;
          const line = $('#secure-follow', root);
          if (line) put(line, followMarkup(data, draft));
          const readLine = $('.secure-read', root);
          if (readLine && draft.read.at) put(readLine, readLineMarkup(draft, !!follow.stopped));
          if (line && follow.stopped) {
            for (const link of root.querySelectorAll('.secure-grant [data-action=secure-read]')) {
              if (link === document.activeElement) line.querySelector('button').focus();
              link.remove();
            }
          }
        };
        const retireGrants = () => {
          draft.follow = { ...draft.follow, stale: true };
          for (const el of root.querySelectorAll('.secure-grant')) {
            if (el.querySelector('pre, [data-action=copy-snippet]')) put(el, retiredGrantMarkup(data));
          }
        };
        const stop = (why) => say({ ...draft.follow, stopped: html`${why} The list no longer changes by itself.` });
        if (waits()) say({});
        for (let round = 0, failed = 0; waits();) {
          if (round === GRANT_ROUNDS) return stop(`${data.name} has not reported a change for 10 minutes.`);
          await wait(GRANT_POLL);
          if (!waits()) return;
          if (!undisturbed()) continue;
          round++;
          let host;
          try { host = await api.call('host', { params: { id: data.host.id } }); failed = 0; } catch (error) {
            if (error.status === 401 || !waits()) return;
            if ([403, 404].includes(error.status) || ++failed === GRANT_FAILURES) return stop(asSentence(words(error)));
            continue;
          }
          if (!waits()) return;
          if (reported(host) === reported(data.host)) continue;
          retireGrants();
          let result;
          try { result = await readSystem(data, { again: true }, waits, () => {}); } catch (error) {
            if (error.status === 401 || !waits()) return;
            result = { state: 'failed', text: words(error) };
          }
          if (!result) return;
          if (result.state !== 'read') return stop(result.text ? html`${data.name} reported a change, but could not be read. ${result.text}` : `${data.name} reported a change, but could not be read.`);
          while (waits() && (!undisturbed() || entering())) {
            if (!draft.follow.held && entering()) say({ ...draft.follow, held: true });
            await wait(200);
          }
          if (!waits()) return;
          // The places belong to the permissions of this reading. They can differ from the answer before it.
          data.host = { ...data.host, linux: result.host.linux, windows_role_report: result.host.windows_role_report };
          draft.follow = null;
          const closed = draft.places.filter((p) => p.reason).map((p) => p.key);
          const here = adrift() || $('#secure-places', root).contains(document.activeElement);
          const before = [...draft.chosen].join();
          take(result);
          if (!draft.chosen.size) preselect();
          if (before === [...draft.chosen].join()) draw();
          else choose(true);
          const opened = here && draft.places.find((p) => closed.includes(p.key) && !p.reason);
          if (opened) root.querySelector(`[data-place="${CSS.escape(opened.key)}"]`)?.focus();
          return followGrants();
        }
      }
      /** The place and what is ticked with it. That happens once: after that every tick is the person's own. */
      function together(key) {
        const places = logic.renewedTogether(draft.places, draft.places.find((p) => p.key === key)).filter((p) => p.key === key || !draft.cleared.has(p.key));
        if (places.length > 1) draft.together = { key, others: places.length - 1 };
        return places;
      }
      function preselect() {
        const open = draft.places.filter((p) => !p.managed && !p.reason && p.kind);
        if (params.place && arrives()) {
          const { kind, params: wanted } = logic.parseKey(params.place);
          const same = open.filter((p) => p.kind === kind);
          const at = logic.linkedPlace(draft.places, kind, wanted);
          const manifest = !draft.places.some((p) => p.key === at) && model.bindingKinds({ agentPlatform: platformOf(data) }, data.adapter).find((k) => k.kind === kind);
          if (manifest?.params?.some((p) => !wanted[p] && !manifest.optional_params?.includes(p))) Object.assign(draft, { typedKind: kind, typedOpen: !same.length });
          else if (manifest) { draft.places.push(logic.typedPlace(manifest, wanted, { connection: target, managed: data.managed })); draft.manual = true; }
          if (draft.places.some((p) => p.key === at && !p.managed && !p.reason)) draft.chosen = new Set(together(at).map((p) => p.key));
          const linked = draft.places.find((p) => p.key === at);
          if (linked?.choices) logic.replaceAt(linked, wanted[logic.REPLACES]);
          for (const name of params.names || []) if (!draft.names.some((n) => n.name === name)) draft.names.push({ name, on: true, typed: true });
        } else if (!draft.chosen.size) {
          const waiting = open.filter((p) => p.waits && (!params.certificate || p.waits === params.certificate));
          for (const p of waiting.length ? waiting : draft.read.state !== 'failed' && logic.renewedTogether(open, open[0]).length === open.length ? open : []) if (!draft.cleared.has(p.key)) draft.chosen.add(p.key);
        }
        draft.consumerId = params.consumer || draft.consumerId || '';
        draft.link = link || draft.link;
        draft.wantedCertificate = params.certificate || chosen().find((p) => p.waits)?.waits || draft.wantedCertificate;
      }

      /** The review of Settings, Device addresses, at the place. Everything that is chosen stays, and the check goes on. */
      async function allowAddress(opener) {
        const p = draft.places.find((x) => x.key === opener.dataset.allowAddress), box = opener.closest('.secure-check').querySelector('[data-allow-review]');
        const { environment, allowLoopback } = data.connection, host = p.endpoint.host;
        const current = () => alive() && box.isConnected && p.endpoint.host === host;
        opener.parentElement.hidden = true;
        box.hidden = false;
        $('#secure-submit button', root).classList.remove('primary'); // one main button: the one of the review
        const view = await V.connections.reviewAddress(box, { environment, host, allowLoopback }, () => { draft.allowed = [...new Set([...draft.allowed || [], host])]; if (alive()) form.requestSubmit(); }, current);
        if (!current()) return;
        // One address and one way: its review opens at once. The person still confirms it there.
        const picks = box.querySelectorAll('[data-pick-address]');
        if (view && picks.length === 1 && !box.querySelector('[data-move-ip]')) { picks[0].checked = true; picks[0].onchange(); }
        else (box.querySelector('input, button') || box).focus();
      }

      function addName() {
        const input = $('#secure-name', root);
        const name = input.value.trim().toLowerCase().replace(/\.$/, '');
        const say = (text) => { $('#secure-name-error', root).textContent = text; input.focus(); };
        if (!name) return say('Enter a name.');
        if (/^https?:|[/\s]/.test(name)) return say('Enter only the name, for example www.example.com.');
        const same = draft.names.find((n) => n.name === name);
        if (same) same.on = same.touched = true;
        else draft.names.push({ name, on: true, typed: true });
        input.value = '';
        recheck();
        $('#secure-name', root)?.focus();
      }

      form.addEventListener('input', ({ target: el }) => {
        const p = el.dataset.secret !== undefined && draft.places.find((x) => x.key === el.dataset.key);
        if (!p || !draft.placeErrors[p.key]) return;
        delete draft.placeErrors[p.key];
        el.closest('li').querySelector('.error-text')?.remove();
      });
      form.addEventListener('change', (event) => {
        const el = event.target;
        if (el.dataset.place !== undefined) {
          draft.cleared[el.checked ? 'delete' : 'add'](el.dataset.place);
          if (el.checked && !draft.together && !draft.saved) for (const p of together(el.dataset.place)) draft.chosen.add(p.key);
          draft.chosen[el.checked ? 'add' : 'delete'](el.dataset.place);
          if (!el.checked && draft.together) draft.together = {};
          delete draft.placeErrors[el.dataset.place];
          choose(true);
        } else if (el.dataset.name !== undefined) {
          const n = draft.names.find((x) => x.name === el.dataset.name);
          n.on = el.checked;
          n.touched = true;
          choose(false);
        } else if (el.dataset.address) {
          const p = draft.places.find((x) => x.key === el.dataset.key);
          p.endpoint[el.dataset.address] = el.value.trim();
          p.endpoint.sni = '';
        } else if (el.dataset.replaces !== undefined) {
          const p = draft.places.find((x) => x.key === el.dataset.key);
          logic.replaceAt(p, el.value);
          delete draft.placeErrors[p.key];
          choose(true);
        } else if (el.dataset.option) {
          const p = draft.places.find((x) => x.key === el.dataset.key);
          p.params = { ...p.params, [el.dataset.option]: el.value };
          delete draft.placeErrors[p.key];
          drawPlaces();
        } else if (el.dataset.ca !== undefined) {
          draft.caProfileId = el.value;
          draft.status = {};
          for (const n of draft.names) if (!n.touched) n.on = true;
          choose(false);
        } else if (el.dataset.dns !== undefined) {
          draft.dns = { ...draft.dns, [el.dataset.dns]: el.value };
          choose(false);
        } else if (el.name === 'secure-certificate') {
          draft.certificateId = el.value;
          draft.decided = true;
          draft.wantedCertificate = '';
          draw();
        } else if (el.name === 'secure-key') {
          draft.keyOn = el.value === 'computer' ? el.value : '';
          draft.error = '';
          draw();
        } else if (el.dataset.typedKind !== undefined) {
          draft.typedKind = el.value;
          draft.typedOpen = true;
          drawPlaces();
        }
      });
      form.addEventListener('click', (event) => {
        const el = event.target.closest('button');
        if (!el) return;
        if (el.dataset.editAddress !== undefined) {
          draft.editing = el.dataset.editAddress;
          drawPlaces();
          root.querySelector(`[data-address=host][data-key="${CSS.escape(draft.editing)}"]`)?.focus();
        } else if (el.dataset.useAddress) {
          // The server is the same for every place, so its address is as well.
          const from = draft.places.find((p) => p.key === el.dataset.key).endpoint.host;
          for (const p of chosen()) if (p.endpoint?.host === from) {
            p.endpoint = { ...p.endpoint, host: el.dataset.useAddress, sni: '' };
            delete draft.placeErrors[p.key];
          }
          draft.error = '';
          draw();
          $('#secure-submit button', root).focus();
        } else if (el.dataset.allowAddress) allowAddress(el);
        else if (el.dataset.addName !== undefined) addName();
        else if (el.dataset.action === 'secure-add-place') {
          const kinds = logic.fillInKinds({ adapter: data.adapter, platform: platformOf(data) });
          const kind = typedKind(draft, kinds);
          const values = Object.fromEntries([...root.querySelectorAll('[data-typed-param]')].map((i) => [i.dataset.typedParam, i.value.trim()]).filter(([, v]) => v));
          const [missing] = logic.missingOf(kind, values);
          if (missing) {
            $('#typed-error', root).textContent = `${fieldOf(kind, missing).label} is required.`;
            const field = root.querySelector(`[data-typed-param="${missing}"]`);
            for (let d = field.closest('details'); d; d = d.parentElement.closest('details')) d.open = true;
            return field.focus();
          }
          const p = logic.typedPlace(kind, values, { connection: target, managed: data.managed });
          if (!draft.places.some((x) => x.key === p.key)) draft.places.push(p);
          draft.chosen.add(p.key);
          draft.typedOpen = false;
          for (const i of root.querySelectorAll('[data-typed-param]')) i.value = '';
          const d = root.querySelector('[data-detail="secure-typed"]');
          if (d) d.open = false;
          choose(true);
          // What is still to decide about the new place stands in its row.
          (root.querySelector(`:is([data-option], [data-secret])[data-key="${CSS.escape(p.key)}"]`) || root.querySelector(`[data-place="${CSS.escape(p.key)}"]`))?.focus();
        } else if (el.dataset.action === 'secure-manual') {
          draft.manual = true;
          draw();
          root.querySelector('[data-place]')?.focus();
        } else if (el.dataset.action === 'secure-read') {
          draft.again = true;
          // The button goes with the list. Its place in the order of the keyboard stays.
          read().then(() => { if (alive() && adrift()) root.querySelector('#secure-places :is([data-place], [data-action=secure-read])')?.focus(); });
        } else if (el.dataset.action === 'secure-check') recheck();
      });
      form.addEventListener('keydown', (event) => {
        if (event.key !== 'Enter' || event.isComposing) return;
        if (event.target.id === 'secure-name') { event.preventDefault(); addName(); }
        else if (event.target.dataset.typedParam) { event.preventDefault(); root.querySelector('[data-action="secure-add-place"]')?.click(); }
      });
      form.addEventListener('submit', async (event) => {
        event.preventDefault();
        submitting = true;
        // After a success the page is left, so nothing may change in it any more.
        submitting = await sendPlan() === true;
      });
      async function sendPlan() {
        const submit = $('#secure-submit button', root);
        // What is sent is what the page shows: nothing changes while it is on its way.
        const busy = (on) => {
          for (const part of ['#secure-places', '#secure-certificate']) $(part, root).inert = on;
          submit.disabled = on;
          submit.textContent = on ? 'Preparing the review…' : 'Review';
        };
        const stop = (text, focus) => {
          busy(false);
          draft.error = text;
          draw();
          const field = focus && root.querySelector(focus) || $('#secure-error', root);
          const detail = field.closest('details');
          if (detail) detail.open = true;
          field.focus();
        };
        const refuseKey = (choice) => {
          draft.check.keyChoice = choice;
          return stop(`The private key cannot be made on ${data.name}. ${choice.reason}`, '[name="secure-key"][value="vernimp"]');
        };
        if ($('#secure-name', root)?.value.trim()) return addName();
        if (!draft.chosen.size) return stop('Tick at least one place.', '[data-place]');
        if (draft.checking) await waitForCheck(draft);
        if (!alive() || !draft.check) return;
        draft.placeErrors = {};
        for (const p of chosen()) {
          const port = Number(p.endpoint?.port);
          if (!p.endpoint || (!p.endpoint.port && p.optional)) continue;
          if (!p.endpoint.host || !Number.isInteger(port) || port < 1 || port > 65535) {
            draft.placeErrors[p.key] = { text: !p.endpoint.host ? 'Enter the address clients use.' : 'Enter a port from 1 to 65535.' };
            draft.editing = p.key;
          }
        }
        const locked = chosen().find((p) => p.secret && !p.params[p.secret] && !root.querySelector(secretField(p.key))?.value);
        if (locked) {
          draft.placeErrors[locked.key] = { text: may('manage') ? 'Enter the password of the file.' : 'The password of this file is not stored yet.' };
          return stop('', secretField(locked.key));
        }
        const wrong = Object.keys(draft.placeErrors)[0];
        if (wrong) return stop('', `[data-address=${draft.places.find((p) => p.key === wrong).endpoint.host ? 'port' : 'host'}][data-key="${CSS.escape(wrong)}"]`);
        let plan = logic.planOf(draft, draft.check);
        if (!plan.certificateId) {
          if (!plan.names.length) return stop('Enter at least one name for the certificate.', '#secure-name');
          if (!plan.caProfileId) return stop('Choose who issues the certificate.', '[data-ca]');
          if (plan.keyOn && !draft.check.keyChoice.possible) return refuseKey(draft.check.keyChoice);
          if (plan.names.some((n) => draft.status?.[n]?.choices && !draft.status[n].ok)) return stop('Choose the DNS provider for the names.', '[data-dns]');
          const refused = plan.names.find((n) => draft.status?.[n] && !draft.status[n].ok && !draft.status[n].unchecked);
          if (refused && draft.status[refused].beyondTeam) return stop(`${data.team} may not use ${refused}. Clear it, or ask an administrator to allow it in the settings of the team.`, `[data-name="${CSS.escape(refused)}"]`);
          if (refused) return stop(byDNS(draft) ? `${refused} cannot be validated. Clear it, or add a DNS provider for it.` : `${refused} cannot be used. ${draft.status[refused].reason}.`, `[data-name="${CSS.escape(refused)}"]`);
        }
        busy(true);
        try {
          // The plan holds only the reference. The password itself is sent once and not kept here.
          for (const p of chosen().filter((p) => p.secret)) {
            const field = root.querySelector(secretField(p.key));
            if (!field?.value) continue;
            const { [p.secret]: stored } = await api.call('createLinuxPFXPassword', { params: { id: data.host.id }, body: { password: field.value } });
            root.querySelector(secretField(p.key)).value = ''; // the row may have been drawn again
            p.params = { ...p.params, [p.secret]: stored };
          }
          plan = logic.planOf(draft, draft.check);
          const check = await api.call('checkSystemSetup', { body: body(plan) });
          if (plan.keyOn && check.keyChoice?.possible === false) return refuseKey(check.keyChoice);
          const places = chosen();
          for (const p of check.problems) if (p.place >= 0) draft.placeErrors[places[p.place].key] = placeProblem(p, places[p.place], data.host?.address);
          if (check.problems.length) {
            const general = check.problems.find((p) => p.place < 0);
            draft.unsuitable = general?.code === 'setup_issuer_unsuitable';
            const n = Object.keys(draft.placeErrors).length;
            return stop(general ? asSentence(general.message) : `${count(n, 'place')} ${n === 1 ? 'needs' : 'need'} attention. The reason is marked there.`,
              draft.unsuitable ? plan.certificateId ? '[name="secure-certificate"]:checked' : '[data-ca]' : n > 0 && `[data-place="${CSS.escape(Object.keys(draft.placeErrors)[0])}"]`);
          }
          let id = draft.setupId;
          if (id) {
            try {
              logic.wasSaved(draft, plan, id, (await api.call('updateSystemSetup', { params: { id }, body: { ...body(plan), version: draft.version } })).version);
            } catch (error) {
              if (error.status === 409) notice.set(id, words(error)); // the next page shows it as it is now
              else if (error.status === 404) id = ''; // removed in the meantime: this is a new one
              else throw error;
            }
          }
          if (!id) {
            const made = await api.call('createSystemSetup', { body: body(plan), idempotencyKey: draft.keyFor(body(plan), 'setup') });
            id = made.id;
            logic.wasSaved(draft, plan, id, made.version);
          }
          location.hash = setupHref(id);
          return true;
        } catch (error) {
          if (error.status === 401 || !alive()) return;
          stop(words(error));
        }
      }
      draft.keyFor ||= api.keyed();

      // A page that comes back shows what was chosen; a failed read is tried again, and so is one from before the computer allowed something else.
      if (['read', 'team'].includes(draft.read.state) && draft.scope === reported(data.host)) {
        const known = new Map(data.managed.map((m) => [m.key, m]));
        for (const p of draft.places) if (known.has(p.key)) { p.managed = known.get(p.key); draft.chosen.delete(p.key); }
        if (arrives()) preselect();
        choose(true);
        followGrants();
      } else {
        // The list that the server keeps can be older than the changed permission, so the computer is asked again.
        if (draft.scope && draft.scope !== reported(data.host)) draft.again = true;
        read();
      }
    },
  };
  async function waitForCheck(draft) {
    while (draft.checking) await wait(100);
  }

  // ---- 3. review ------------------------------------------------------------------------------
  // The server writes the review and says how far each step is. This page only draws both.
  const objectWords = { system: 'the system', ca: 'the certificate authority', dns: 'the DNS provider', certificate: 'the certificate' };
  const changeHref = (setup) => `#secure/system/${encodeURIComponent(setup.connectionProfileId)}?setup=${encodeURIComponent(setup.id)}${setup.ownerTeamId ? '&team=' + encodeURIComponent(setup.ownerTeamId) : ''}`;
  const causeOf = (p) => ({ code: p.code, summary: p.message, severity: 'error', evidence: p.evidence || {} });
  const problemBlock = (p, more) => V.causes.block(p.code ? causeOf(p) : null, { text: p.message, here: location.hash, ...more });

  /** What one approval allows, with the names of what it is about. */
  function approvalWords(a, data) {
    const { setup } = data;
    const r = setup.review;
    const place = r.places[a.place] && placeOf(data, r.places[a.place]);
    const certificate = html`<strong>${r.certificate.name}</strong>`;
    // A key that the computer makes is never put there.
    const put = html`Put ${certificate}${!r.keyOnComputer && ' and its private key'} on <strong>${r.system}</strong>, ${place}`;
    const stays = r.keyOnComputer && '. Its private key is made there and never sent';
    switch (a.action) {
      case 'enable_worker_delivery': return html`Let VERNIMP change certificates on <strong>${r.system}</strong>`;
      case 'pair': return html`${put}${stays}`;
      case 'first_delivery': return html`Install ${certificate} on <strong>${r.system}</strong> for the first time`;
      case 'standing': return html`Renew ${certificate}${r.keyOnComputer ? html`, make each new key on <strong>${r.system}</strong>` : ''} and install each new version ${reached(r) === 1 ? 'there' : `in ${reached(r)} places`} without asking again`;
      case 'deliver': return html`Install ${certificate} on <strong>${r.system}</strong> once`;
      case 'first': return html`${put}, now${stays}`;
      case 'issue': return html`Order ${certificate}${r.certificate.issuer && html` from <strong>${r.certificate.issuer}</strong>`}`;
      default: return V.approvals.ACTION_WORDS[a.action] || a.action;
    }
  }
  /** Everything the click allows: the approvals, and each place that is filled right away without one of its own. */
  function allows({ review: r, steps }) {
    const named = (i) => r.approvals.some((a) => ['pair', 'first_delivery', 'deliver'].includes(a.action) && (a.place === i || a.place < 0));
    const there = (i) => steps.some((s) => s.key === 'place' && s.place === i && ['done', 'seen'].includes(s.state));
    return [...r.places.flatMap((_, i) => named(i) || there(i) ? [] : { action: 'first', place: i }), ...r.approvals];
  }
  const reached = (r) => r.standing ? r.standing.places.length + r.standing.others : r.places.length;

  /** Gives the approval the setup waits for. The server writes it from the review with this revision. */
  async function giveApproval(setup, a, password, host) {
    const request = { setupId: setup.id, revision: setup.review.revision };
    // Without a password the last confirmation counts, or the one that the approval before this one asked for.
    const covered = !password && (!V.confirm.microsoft() || !!await V.confirm.covering(a.action));
    return V.confirm.guarded({ covered, values: { ownPassword: password }, passwordAs: 'password', route: 'reauthApproval', body: request, host, unchanged: '' }, (proof) => {
      const body = { ...request, ...proof };
      return api.call('createApproval', { body, idempotencyKey: api.keyed()(body) });
    });
  }

  /**
   * Starts or continues a setup with the review the person has just read. It gives only the approvals named there;
   * anything else stops the run and is shown on the page.
   */
  async function run(setup, announced, password, host) {
    const key = (a) => `${a.action} ${a.place}`;
    // The part before the dot stands for the facts. The rest is the list of approvals, which gets shorter.
    const facts = (s) => s.review.revision.split('.')[0];
    const open = announced.map(key);
    for (;;) {
      const state = await api.call('continueSystemSetup', { params: { id: setup.id }, body: { revision: setup.review.revision } });
      const next = state.needs === 'approval' && state.review.approvals[0];
      const at = next && facts(state) === facts(setup) ? open.indexOf(key(next)) : -1;
      if (at < 0) return state;
      open.splice(at, 1);
      if (await giveApproval(state, next, password, host) === V.forms.CANCELLED) return state;
    }
  }

  function renewalWords(data) {
    const r = data.setup.review;
    if (!r.unattended && r.production.length) return r.certificate.id ? 'Each new version waits for an approval before it is installed here.' : 'Each renewal waits for an approval.';
    const more = r.standing && reached(r) > r.places.length;
    const added = r.previous && reached(r) - r.previous.places;
    const actions = r.previous ? r.standing.actions.filter((a) => !r.previous.actions.includes(a)) : [];
    return html`${r.certificate.signedByHand ? 'Request each new version and upload it before this one expires. VERNIMP reminds you. It then goes to' : 'By itself, in time before it expires. Each new version goes to'} ${more ? html`these ${reached(r)} places:
        <ul class="plain">${r.standing.places.map((p) => html`<li>${p.system}, ${placeOf(data, p)}</li>`)}${r.standing.others > 0 && html`<li>${count(r.standing.others, 'place')} of other teams</li>`}</ul>` : 'the same places.'}
      ${r.standing && html`<small>${r.standing.expiresAt ? html`The approval ends ${date(r.standing.expiresAt)}.` : 'The approval has no end date.'}</small>`}
      ${r.previous && html`<small>${added > 0 ? `${added === 1 ? 'This place joins' : `These ${added} places join`} the approval that exists for its renewal.` : 'There is an approval for this already.'}
        ${actions.length > 0 && ` It then also covers: ${list(actions.map((a) => (V.approvals.ACTION_WORDS[a] || a).toLowerCase()))}.`}${r.previous.approverDisabled && ' Whoever gave it may no longer approve, so yours replaces it.'}
        ${r.previous.addedAgents.length > 0 && ` It then also covers requests sent by ${list(r.previous.addedAgents.map((a) => a.name))}.`}</small>`}`;
  }

  /** What is lost for good, named before anyone confirms it. The adapter says why, and what helps. */
  function lossWords(data) {
    const r = data.setup.review;
    const lost = r.places.filter((p) => p.replaces);
    return lost.length > 0 && html`<div class="notice secure-loss">${lost.map((p) => {
      const { issuer, notAfter, fingerprint, notice } = p.replaces;
      const where = r.places.length > 1 ? html` for ${placeOf(data, p)}` : '';
      if (!notice) return html`<p><strong>There is no certificate yet${where}.</strong> VERNIMP can replace the new one later, but it does not remove it again.</p>`;
      return html`<p><strong>${fingerprint ? html`The certificate used now${where} cannot be brought back` : html`This cannot be undone${where}`}.</strong>
        ${fingerprint && html`It is${issuer && html` from ${issuer} and`} valid until ${date(notAfter)} (fingerprint <code>${fingerprint.slice(0, 16).toUpperCase().match(/../g).join(':')}…</code>). `}${notice}</p>`;
    })}</div>`;
  }

  const beyondTeam = (r) => r.beyondTeam.length > 0 && html`<p class="notice">This goes beyond what ${r.ownerTeam} may do: ${list(r.beyondTeam)}. Only a global administrator can go on with it.</p>`;

  /** Who gets the new certificate at a place with several services, by their settings: no port was asked for this. */
  function beforeFacts(b, r) {
    const words = V.hostInventory.mailWords;
    const one = b.canChange.length === 1, c = r.certificate;
    return html`<ul class="plain">${b.usedBy.map((s) => html`<li class="break">${words(s)}</li>`)}</ul>
      <small class="break">By the settings of Exchange they use “${b.name || 'a certificate without a name'}”${b.issuer && ` from ${b.issuer}`} now, valid until ${date(b.notAfter)}.</small>
      ${namedMarkup(b.usedBy.filter((s) => s.named), c.names, { acme: c.acme, issuer: c.issuer, newName: r.newName })}
      ${b.canChange.length > 0 && html`<p class="notice"><strong>Exchange can change these too:</strong> <span class="break">${list(b.canChange.map(words))}</span>. ${one ? 'It does' : 'They do'} not use the old certificate. Exchange moves ${one ? 'it' : 'them'} by itself if the new one has the right name.</p>`}`;
  }

  /**
   * The maintenance window that a place gets. The one of the system is left out only before the start and while it
   * allows any time: once something is there, the rule may have changed since the person read it.
   */
  function placeWindow(setup, { window: w }) {
    if (!w || w.system && w.days === 'off' && setup.state === 'draft') return '';
    const words = V.systemParts.windowSummary(w.days ? w : { state: 'invalid' }).replace(/^Every/, 'every');
    return html`<small>Maintenance window: ${w.system ? html`the same as the system, ${words}.` : html`its own, ${words}. The certificate already has it on this system.`}</small>`;
  }

  /** The facts a person agrees to, all from the review of the server. */
  function reviewFacts(data) {
    const { setup, kinds } = data;
    const r = setup.review;
    const c = r.certificate;
    const text = (p) => placeOf(data, p);
    const effectOf = (p) => kinds.get(p.kind)?.effect || 'No restart. The system switches to the new certificate.';
    const effects = [...new Set(r.places.map(effectOf))];
    const own = r.port ? html`<code>${model.addressOf(r)}</code>` : r.system;
    const live = [...new Map(r.places.flatMap((p) => p.check === 'target' ? [['', own]] : p.check === 'wire' ? p.endpoints.map((e) => [model.addressOf(e) + ' ' + (e.sni || ''), addressText(e, e.sni)]) : [])).values()];
    const quiet = r.places.filter((p) => !['target', 'wire'].includes(p.check));
    const unseen = r.places.flatMap((p) => p.before?.usedBy.filter((s) => s.kind === 'send') || []);
    return html`<dl class="definition secure-summary">${[
      ['Certificate', html`<span class="break">${c.names.join(', ')}</span>
        <small>${c.id ? html`“${c.name}”, already in VERNIMP` : 'New'}${c.issuer && html`, issued by ${c.issuer}`} ${environment(c.issuerEnvironment || c.environment)}</small>
        ${r.validatedBy.length > 0 && html`<small>Names validated through ${list(r.validatedBy)}</small>`}
        ${r.missingNames.length > 0 && html`<p class="notice"><strong>No longer in the certificate:</strong> <span class="break">${list(r.missingNames)}</span>. People who use ${r.missingNames.length === 1 ? 'this name' : 'these names'} get a warning.</p>`}
        ${r.places.some((p) => p.before?.moreNames) && html`<p class="notice">The old certificate has more names than the computer reported. Compare them before you go on.</p>`}`],
      ['Goes to', html`${r.system}${r.port > 0 && html` <small class="secure-inline"><code>${model.addressOf(r)}</code></small>`}
        <ul class="plain">${r.places.map((p) => html`<li>${text(p)}${Object.entries(p.options).map(([k, v]) => html`<small>${k}: ${v}</small>`)}${placeWindow(setup, p)}</li>`)}</ul>`],
      ...r.places.filter((p) => p.before).map(({ before: b }) => ['Gets the new certificate', beforeFacts(b, r)]),
      r.keyOnComputer && ['Private key', html`Made on ${r.system} and never sent<small>VERNIMP cannot download or back up this key, and no other system can use it. If ${r.system} is lost, order a new certificate.</small>`],
      r.ownerTeam && ['Belongs to', html`${r.ownerTeam}${beyondTeam(r)}`],
      ['During the change', html`${effects.length === 1 ? effects[0] : html`<ul class="plain">${effects.map((what) => html`<li>${list(r.places.filter((p) => effectOf(p) === what).map(text))}: ${what}</li>`)}</ul>`}
        ${r.deliveryNotices?.length && V.approvals.deliveryNotices(r.deliveryNotices)}`],
      ['Afterwards', html`${live.length > 0 && html`VERNIMP connects to ${live.map((x, i) => html`${i > 0 && (i === live.length - 1 ? ' and ' : ', ')}${x}`)} and checks that the new certificate is served.`}
        ${quiet.length > 0 && html`${live.length > 0 && html`<br>${list(quiet.map(text))}: `}VERNIMP reads the setting back. ${quiet.some((p) => p.check === 'none') ? 'It has no address to check the result over the network.' : 'The network does not show it.'}`}
        ${unseen.length > 0 && html`<small class="break">VERNIMP cannot check ${list(unseen.map(V.hostInventory.mailWords))}, because no port shows ${unseen.length === 1 ? 'its certificate' : 'their certificates'}.</small>`}`],
      ['Renewal', renewalWords(data)],
      V.approvals.agentsRow(r.agents),
      ['Production', r.production.length ? html`${V.ui.label('Production', 'warning')} ${list(r.production.map((o) => `${objectWords[o.type] || ''} ${o.name}`.trim()))}`
        : `No. Nothing here is marked as production.${c.issuerEnvironment === 'staging' ? ' A browser accepts a certificate from a staging authority only if it trusts that authority.' : ''}`],
    ].filter(Boolean).map((row) => Array.isArray(row) ? html`<div><dt>${row[0]}</dt><dd>${row[1]}</dd></div>` : row)}</dl>`;
  }

  const cannotApprove = (setup) => setup.state === 'draft' ? html`<p class="secure-ask"><strong>An administrator has to approve this.</strong> Start it, and the next page has the address to send them. After the approval VERNIMP goes on by itself.</p>`
    : html`<div class="secure-ask"><p><strong>An administrator has to approve this.</strong> Send them the address of this page. After the approval VERNIMP goes on by itself.</p>
      <div class="actions"><code class="break" id="secure-link">${location.origin + location.pathname + setupHref(setup.id)}</code><button type="button" data-copy-link>Copy the address</button></div></div>`;

  function confirmMarkup(data) {
    const { setup, session, said } = data;
    const { approvals } = setup.review;
    const draft = setup.state === 'draft';
    const allowed = setup.mayApprove;
    const covered = allowed && approvals.length > 0 && approvals.every((a) => V.confirm.recent(session, a.action));
    const lapsed = setup.steps.find((s) => s.problem?.code === 'setup_approval_lapsed')?.problem.evidence;
    const again = setup.steps.find((s) => s.action === 'confirm')?.problem;
    return html`<form id="secure-confirm" class="secure-confirm" novalidate>
      ${lapsed && html`<p class="notice">An approval for this ${{ revoked: 'was revoked', rejected: 'was rejected' }[lapsed.state] || 'expired'} ${when(lapsed.at)}, before it was used.</p>`}
      ${again && html`<p class="notice"><strong>Read this once more.</strong> ${again.message}</p>`}
      ${lossWords(data)}
      ${draft && setup.review.production.length > 0 && (!setup.plan.unattended || approvals.some((a) => a.action === 'standing')) && html`<label class="secure-dns"><input type="checkbox" id="secure-unattended" ${setup.plan.unattended && html`checked`} /><span>Renew and install by itself</span></label>`}
      ${approvals.length > 0 && html`<h3 class="secure-label">${allowed ? 'With this you approve' : 'This needs approval'}</h3>
        <ul class="secure-approvals">${allows(setup).map((a) => html`<li>${approvalWords(a, data)}</li>`)}</ul>`}
      ${approvals.length > 0 && !allowed && cannotApprove(setup)}
      ${approvals.length > 0 && allowed && (covered ? V.confirm.recentNote(session.recentConfirmation) : V.confirm.microsoft() ? V.confirm.note() : html`<div class="secure-password"><label for="secure-password">${V.confirm.passwordName()}</label>
          <input type="password" id="secure-password" autocomplete="current-password" aria-describedby="secure-confirm-error" /></div>`)}
      <p class="error-text" id="secure-confirm-error" role="alert">${said || ''}</p>
      <div class="actions">${draft && html`${button('Discard', { action: 'secure-discard', data: { id: setup.id }, tone: 'link' })}${linkButton('Change', changeHref(setup))}`}
        ${(allowed || draft) && html`<button type="submit" class="primary">${!draft ? approvals.length ? 'Approve' : 'Deliver' : allowed || !approvals.length ? setup.review.certificate.id ? 'Deliver' : 'Order and deliver' : 'Start and wait for approval'}</button>`}</div></form>`;
  }

  /** Stopped, and it goes on with what the review says now. So the review is shown, and only it has the button. */
  const continues = (setup) => setup.needs === 'repair' && setup.steps.some((s) => s.action === 'continue');

  /** The same review before the start, while it waits for an approval and where it stopped. */
  function reviewPanel(data) {
    const { setup } = data;
    const { problems } = setup.review;
    if (continues(setup)) {
      const stops = setup.steps.filter((s) => s.action === 'continue');
      return panel('Review', html`${stops.map((s) => stopCause(s, data))}${setup.review.places.length > 0 && reviewFacts(data)}
        ${setup.mayManage && html`<div class="actions">${continueButton(setup, stops.some((s) => linked(s, data)) ? '' : 'primary')}</div>`}`);
    }
    if (setup.state !== 'draft' && setup.needs !== 'approval') return '';
    return panel('Review', html`${setup.review.places.length > 0 && reviewFacts(data)}
      ${!setup.mayManage && setup.state === 'draft' ? html`<p>${setup.author} prepared this. An administrator, or a manager of the team that owns it, can start it.</p>`
        : problems.length ? html`${problems.map((p) => problemBlock(p, { extra: setup.review.places.length > 1 && setup.review.places[p.place] && html`<p>${placeOf(data, setup.review.places[p.place])}</p>` }))}
          <div class="actions">${button('Discard', { action: 'secure-discard', data: { id: setup.id }, tone: 'link' })}${linkButton('Change', changeHref(setup), 'primary')}</div>`
        : confirmMarkup(data)}`);
  }

  function bindConfirm(root, data) {
    const form = $('#secure-confirm', root);
    if (!form) return;
    const { setup } = data;
    const unattended = $('#secure-unattended', form);
    if (unattended) unattended.onchange = async () => {
      unattended.disabled = true;
      const { id, connectionProfileId, ownerTeamId, plan, version } = setup;
      try {
        const saved = await api.call('updateSystemSetup', { params: { id }, body: { connectionProfileId, ...(ownerTeamId ? { ownerTeamId } : {}), plan: { ...plan, unattended: unattended.checked }, version } });
        for (const d of drafts.values()) if (d.setupId === id && d.version === version) Object.assign(d, { unattended: unattended.checked, version: saved.version });
      } catch (problem) {
        if (problem.status === 401) return;
        notice.set(id, words(problem));
      }
      await V.app.reload();
      $('#secure-unattended')?.focus();
    };
    form.onsubmit = async (event) => {
      event.preventDefault();
      const field = $('#secure-password', form);
      const error = $('#secure-confirm-error', form);
      const submit = $('button[type=submit]', form);
      error.textContent = '';
      if (field && !field.value) {
        error.textContent = 'Enter your password to approve this.';
        return field.focus();
      }
      const password = field?.value || '';
      if (field) field.value = '';
      submit.disabled = true;
      submit.textContent = 'Starting…';
      try {
        await run(setup, setup.mayApprove ? setup.review.approvals : [], password, form);
      } catch (problem) {
        if (problem.status === 401 || !form.isConnected) return;
        // What was done stays done. The page shows it, and only the refused part is asked again.
        notice.set(setup.id, [400, 403, 429].includes(problem.status) ? refused(problem) : words(problem));
      }
      if (!form.isConnected) return;
      await V.app.reload();
      ($('#secure-password') || $('#secure-confirm button[type=submit]'))?.focus();
    };
  }
  // The certificate may exist by now, so "nothing was done" would be wrong here.
  const refused = (problem) => /\bpassword is wrong\b/i.test(problem.message || '') ? 'The password is wrong. Nothing was approved. Enter it again.'
    : V.approvals.approvalFailure(problem).replace(' Nothing was approved and nothing was done.', ' Nothing was approved.');
  /** The refusal of the last attempt, shown once on the page that the attempt changed. */
  const notice = new Map();

  // ---- 4. progress ----------------------------------------------------------------------------
  const MARKS = { done: ['✓', 'Done', 'is-complete'], seen: ['✓', 'Seen on the network', 'is-complete'], working: ['●', 'In progress', 'is-current'], person: ['×', 'Stopped', 'is-failed'], gone: ['×', 'Removed', 'is-failed'], waiting: ['○', 'Not started', 'is-pending'] };
  const APPROVE = ['!', 'Waits for approval', 'is-stale'];

  const rowOf = (step, { setup, cert }) => cert?.rows?.find((r) => r.binding.id === setup.plan.places[step.place]?.bindingId);

  /** One step in words. The state is the server's; the certificate adds times and names. */
  function stepText(step, data) {
    const { setup, cert } = data;
    const issuer = setup.review.certificate.issuer || 'The authority';
    const row = rowOf(step, data);
    const waits = step.action === 'approve' ? 'Waits for an approval.' : step.action === 'confirm' ? 'Waits for you. See the review above.'
      : step.action === 'continue' && continues(setup) && 'The cause is in the review above.';
    switch (step.key) {
      case 'prepare': return ['Preparation', waits || step.state === 'done' && cert && html`<a href="#certificates/${encodeURIComponent(cert.id)}">${cert.name}</a> may be installed on ${setup.connectionName}.`];
      case 'issue': {
        const version = cert?.versions?.find((v) => v.number === cert.currentVersion);
        const job = cert?.issueJob;
        return ['Certificate', waits || (step.state === 'done' ? version && html`Issued ${when(version.issuedAt)}. Valid until ${date(version.notAfter)}.`
          : step.state !== 'working' ? '' : job?.cause && job.state === 'queued' ? html`Waiting for ${issuer}. ${V.causes.sentence(job.cause)} VERNIMP tries again ${when(job.nextRunAt)}.`
          : `${issuer} is checking the names. This usually takes a few minutes.`)];
      }
      case 'place': {
        const p = setup.plan.places[step.place];
        const { consumer, binding } = row || {};
        const worker = consumer?.worker;
        const seen = binding?.endpoints?.find((e) => e.fingerprintMatch);
        return [placeOf(data, p), waits || (step.state === 'seen' ? seen ? html`${binding.deployment?.boundAt && html`Installed ${when(binding.deployment.boundAt)}. `}<code>${model.addressOf(seen)}</code> serves the new certificate. Seen ${when(seen.checkedAt)}.` : 'The new certificate is served.'
          : step.state === 'done' ? setup.review.places[step.place]?.check === 'none' ? 'Installed. Not checked over the network, because VERNIMP has no address for it.' : 'Installed and read back on the system. The network does not show it.'
          : step.state === 'working' ? worker?.last_seen && clock.now() - Date.parse(worker.last_seen) > 3 * 60e3 ? html`Waiting for ${worker.hostname}. Its agent last reported ${when(worker.last_seen)}.` : 'Installing and checking…'
          : step.opensAt && html`Nothing is delivered${consumer && html` to <a href="#consumers/${encodeURIComponent(consumer.id)}">${consumer.name}</a>`} before ${when(step.opensAt)}. It then starts by itself.`)];
      }
      default: return ['Renewal', waits || step.state === 'done' && cert && (cert.approvalGap ? html`Renewal needs an approval by ${when(cert.approvalNeededBy)}. <a href="#certificates/${encodeURIComponent(cert.id)}">Approve it</a>`
        : cert.paused ? 'Paused.' : cert.renewalStartsAt && html`By itself, from ${date(cert.renewalStartsAt)}.`)];
    }
  }

  /** What brings a stopped place forward: the same actions as on the page of its binding. */
  function placeAction({ consumer, binding }, tone) {
    const next = model.nextStep(binding, consumer);
    const delivery = model.bindingDelivery(binding);
    const team = binding.teamManaged ?? consumer.teamManaged;
    const data = { consumer: consumer.id, binding: binding.id, deployment: delivery?.id || '', version: next.version || '' };
    const again = (t) => button(model.ruleOf(consumer, binding).deliveriesHeld ? 'Deliver now…' : 'Retry delivery', { action: 'retry-delivery', data, tone: t, ...V.pieces.deliveryAccess(delivery.mode, team) });
    return next.kind === 'deliver' ? button(next.label, { action: 'deliver', data, tone, ...V.pieces.deliveryAccess('deploy', team) })
      : next.kind === 'retry' ? again(tone)
      : next.kind === 'probe' ? html`${V.bindingCheckButton(consumer, binding, { primary: !!tone })}${again('')}`
      : next.kind === 'setup' ? V.firstSetup.control(consumer, binding)
      : next.kind === 'switch' && may('manage') ? button(next.label, { action: 'switch-binding', data, tone })
      : linkButton('Open the delivery', `#consumers/${encodeURIComponent(consumer.id)}?binding=${encodeURIComponent(binding.id)}`, tone);
  }

  /** The service that stopped, and for one that the host holds "Check again" beside the sentence that says when VERNIMP goes on. */
  function heldPlace({ consumer, binding }) {
    const delivery = model.bindingDelivery(binding);
    return { ...V.pieces.serviceOf(binding.kind, binding.params, consumer.worker),
      again: model.nextStep(binding, consumer).again && button('Check again', { action: 'retry-delivery', data: { consumer: consumer.id, binding: binding.id, deployment: delivery.id, again: 'yes' },
        ...V.pieces.deliveryAccess(delivery.mode, binding.teamManaged ?? consumer.teamManaged) }) };
  }

  const stopOf = (step, { setup }) => step.problem.code ? named(causeOf(step.problem), setup.connectionName) : null;
  /** The cause has a link that solves it, which is then the first thing to do. */
  const linked = (step, data) => V.causes.wants(stopOf(step, data)) === 'link';
  /** Continues with the review of this page and no other. The server refuses if something else applies by then. */
  const continueButton = (setup, tone) => button('Continue', { action: 'secure-continue', data: { id: setup.id, revision: setup.review.revision }, tone });
  /** A refusal of the server is written like the rest of a line. Here it stands alone. */
  const sentence = (text) => text.replace(/^[a-z](?=[a-z]* )/, (c) => c.toUpperCase()).replace(/[^.!?]$/, '$&.');
  /** Why a step stopped. For a cause without a repair of its own the review and "Continue" are the next step. */
  function stopCause(step, data) {
    const row = rowOf(step, data);
    return problemBlock({ ...step.problem, message: sentence(stopOf(step, data)?.summary || step.problem.message) }, { key: step.key + step.place, lead: true, step: step.action !== 'continue' || step.problem.code !== 'failed', certificateHref: '#certificates/' + encodeURIComponent(data.cert?.id || ''), consumerHref: row && '#consumers/' + encodeURIComponent(row.consumer.id), ...(row && step.action === 'retry' && heldPlace(row)) });
  }

  /** The cause of a stopped step and the one action the server names for it. */
  function repair(step, data) {
    const { setup, cert } = data;
    const tone = linked(step, data) ? '' : 'primary';
    const row = rowOf(step, data);
    const next = cert && ['order', 'retry'].includes(step.action) && step.key === 'issue' && V.certificateNext(cert);
    const action = step.action === 'continue' ? setup.mayManage && continueButton(setup, tone)
      : step.action === 'restart' ? setup.mayManage && button('Start again', { action: 'secure-restart', data: { id: setup.id }, tone })
      : next ? next.markup(tone) || linkButton('Open the certificate', '#certificates/' + encodeURIComponent(cert.id), tone)
      : row && (step.action === 'check' ? V.bindingCheckButton(row.consumer, row.binding, { primary: !!tone }) : step.action !== 'resume' && placeAction(row, tone));
    return html`${stopCause(step, data)}
      ${step.action === 'order' && next.note && html`<p>${next.note}</p>`}${action && html`<div class="actions">${action}</div>`}`;
  }

  const progressMarkup = (data) => html`<ol class="track secure-track" aria-label="Progress">${data.setup.steps.map((step) => {
    const [mark, word, css] = ['approve', 'confirm'].includes(step.action) ? APPROVE : MARKS[step.state];
    const [label, text] = stepText(step, data);
    return html`<li class="${css}" ${['working', 'person'].includes(step.state) && html`aria-current="step"`}><span class="track-icon" aria-hidden="true">${mark}</span>
      <div class="track-copy"><strong>${label}</strong><span class="visually-hidden"> ${word}.</span>${text && html`<p>${text}</p>`}${step.problem && !['approve', 'confirm'].includes(step.action) && !(step.action === 'continue' && continues(data.setup)) && repair(step, data)}</div></li>`;
  })}</ol>`;

  /** What is true now. That it was finished once is history. */
  const secured = (setup) => setup.state === 'finished' && setup.steps.every((s) => ['done', 'seen'].includes(s.state));

  function heading({ setup, cert }, allowed) {
    const name = setup.connectionName || setup.review.system || 'a system';
    if (setup.state === 'draft') {
      return [html`Add a certificate to ${name}`, `Nothing is ordered or delivered yet.${allowed.length ? ` ${list(allowed)} ${allowed.length > 1 ? 'stay' : 'stays'} allowed, also if you discard this.` : ''}`];
    }
    if (setup.state === 'finished' && !secured(setup)) {
      const gone = setup.steps.find((s) => s.state === 'gone');
      return [gone ? html`${{ prepare: 'The connection to', issue: 'The certificate for' }[gone.key] || 'A place on'} ${name} is gone` : setup.needs ? html`${name} needs attention` : name, html`Finished on ${date(setup.updatedAt)}.`];
    }
    if (setup.state === 'finished') return [setup.steps.some((s) => s.key === 'place' && s.state === 'done') ? html`The certificate is on ${name}` : html`${name} serves the new certificate`, cert && html`${cert.names.slice(0, 3).join(', ')}${cert.names.length > 3 && ` +${cert.names.length - 3}`}`];
    return [html`Putting the certificate on ${name}`, setup.steps.some((s) => s.state === 'gone') ? 'It cannot go on.' : continues(setup) && setup.mayManage ? 'It stopped. Read the cause and what applies now, then continue.' : setup.needs === 'repair' ? 'It stopped. Solve the cause below and it goes on from there.' : setup.needs === 'approval' ? 'It waits for an approval and then goes on by itself.' : 'You can leave this page. VERNIMP goes on without it.'];
  }

  views['secure-setup'] = {
    section: 'certificates', parent,
    title: (d) => d.setup?.connectionName || NAME,
    async load({ id }) {
      if (api.isSample()) return { refused: true };
      const [setup, { adapters }, session] = await Promise.all([load('systemSetup', { id }), load('adapters'), load('session')]);
      // Its times and its own actions; without it the steps still say everything.
      const cert = setup.certificateId && setup.state !== 'draft' ? await views.certificate.load({ id: setup.certificateId }).catch((error) => { if (error.status === 404) return null; throw error; }) : null;
      // The certificate comes first: its actions on this page are the ones of its own page.
      return { ...cert, setup, cert, session, kinds: new Map(adapters.flatMap((a) => model.bindingKinds(null, a)).map((k) => [k.kind, k])) };
    },
    busy: (d) => d.setup?.state === 'open' && (!d.setup.needs || d.setup.needs === 'approval' && !d.setup.mayApprove),
    render(data) {
      if (data.refused) return refusal();
      const { setup, cert, session } = data;
      data.said = notice.get(setup.id);
      // The address was a decision of its own, saved before this review.
      // Remember only positions in this version of the review, never the addresses or the form.
      let allowed = [];
      if (setup.state === 'draft' && setup.mayManage && setup.mayApprove && !session.activeTenantId) {
        const { id, version } = setup, user = session.user.id;
        const hosts = setup.review.places.flatMap((p) => p.endpoints || []).map((e) => e.host);
        const saved = globalThis.history?.state?.addressReview;
        const local = [...drafts.values()].find((d) => d.setupId === id && d.version === version)?.allowed;
        if (local?.length) {
          allowed = local;
          data.addressReview = { user, id, version, indices: local.map((host) => hosts.indexOf(host)).filter((i) => i >= 0) };
        } else if (saved?.id === id && saved.version === version && saved.user === user && Array.isArray(saved.indices)) {
          allowed = saved.indices.map((i) => hosts[i]).filter(Boolean);
        }
      }
      const [name, text] = heading(data, allowed);
      const done = secured(setup);
      const review = reviewPanel(data);
      // A form that asks again says it at the field; otherwise it stands above the steps.
      return html`${title(name, text, done && html`${cert && linkButton('Open the certificate', '#certificates/' + encodeURIComponent(cert.id))}${V.setupGuide?.open ? linkButton('Back to the setup guide', '#settings/setup', 'primary') : linkButton('Add another certificate…', '#secure', 'primary')}`)}
        ${data.said && (!review || continues(setup) || setup.review.problems.length > 0) && html`<p class="notice" role="alert">${data.said}</p>`}
        ${review}${setup.state !== 'draft' && panel('Progress', progressMarkup(data))}
        ${done && setup.review.certificate.issuerEnvironment === 'staging' && html`<p class="notice">This is a trial certificate. A browser accepts it only if it trusts the authority. ${cert?.actions && may('manage') ? html`<a href="#certificates/${encodeURIComponent(cert.id)}">Change its authority</a> to a trusted one when you are ready.` : ''}</p>`}
        ${setup.state === 'open' && setup.mayManage && html`<p class="secure-end">${button('Stop following this', { action: 'secure-end', data: { id: setup.id }, tone: 'link' })}</p>`}`;
    },
    bind(root, data) {
      const { setup } = data;
      if (!setup) return;
      notice.delete(setup.id);
      if (data.addressReview) {
        try { history.replaceState({ ...history.state, addressReview: data.addressReview }, ''); } catch { /* The review still works without history. */ }
      }
      // What was read of this system before is no longer true once its certificate is there.
      if (setup.state !== 'draft') for (const [key, d] of drafts) if (d.setupId === setup.id || key.startsWith(setup.connectionProfileId + ' ')) drafts.delete(key);
      bindConfirm(root, data);
      const copy = $('[data-copy-link]', root);
      if (copy) copy.onclick = async () => {
        try {
          await navigator.clipboard.writeText($('#secure-link', root).textContent);
          copy.textContent = 'Copied';
        } catch {
          getSelection().selectAllChildren($('#secure-link', root));
          copy.textContent = 'Press Ctrl+C to copy';
        }
      };
    },
  };

  /** Saves a plan and opens its review: the one page where a person confirms what is delivered. */
  async function review(connectionProfileId, ownerTeamId, plan) {
    const body = { connectionProfileId, ...(ownerTeamId ? { ownerTeamId } : {}), plan };
    const { id } = await api.call('createSystemSetup', { body, idempotencyKey: api.keyed()(body) });
    location.hash = setupHref(id);
  }
  /** The whole rest for places that were saved and still wait for their first delivery. */
  V.actions.register('secure-place', async (el) => {
    const said = el.textContent;
    el.disabled = true;
    el.textContent = 'Preparing the review…';
    try {
      const { consumer: id, certificate: certificateId } = el.dataset;
      const [consumer, certificate] = await Promise.all([load('consumer', { id }), load('certificate', { id: certificateId })]);
      const places = consumer.bindings.filter((b) => b.firstDelivery && b.certificateId === certificateId).map((b) => logic.placeOfBinding(consumer, b));
      if (places.length) return await review(consumer.connectionProfileId, certificate.ownerTeamId, { places, names: certificate.names, certificateId, unattended: true });
      toast('The first delivery has started already.', { tone: 'success' });
      await V.app.reload();
    } catch (error) {
      if (error.status !== 401) toast(words(error), { tone: 'error' });
    }
    if (el.isConnected) { el.disabled = false; el.textContent = said; }
  });
  V.actions.register('secure-continue', async (el) => {
    el.disabled = true;
    el.textContent = 'Continuing…';
    try {
      await api.call('continueSystemSetup', { params: { id: el.dataset.id }, body: { revision: el.dataset.revision } });
    } catch (error) {
      if (error.status !== 401) toast(words(error), { tone: 'error' });
    }
    await V.app.reload();
  });
  /** Forgets a setup and leaves the page. What was created stays. */
  const leave = (said, to) => async (el) => {
    el.disabled = true;
    try {
      await load('removeSystemSetup', { id: el.dataset.id });
    } catch (error) {
      el.disabled = false;
      if (error.status !== 401) toast(words(error), { tone: 'error' });
      return;
    }
    for (const d of drafts.values()) if (d.setupId === el.dataset.id) d.setupId = '';
    if (said) toast(said, { carry: true });
    location.hash = to(V.current.data.setup);
  };
  V.actions.register('secure-discard', leave('Discarded. Nothing was ordered or delivered.', () => '#secure'));
  V.actions.register('secure-restart', leave('', (s) => s?.steps.some((x) => x.problem?.evidence?.removed === 'connection') ? '#secure' : systemHref({ id: s.connectionProfileId, teamId: s.ownerTeamId })));
  V.actions.register('secure-end', (el) => {
    const { setup, cert } = V.current.data;
    const kept = [cert && `the certificate ${cert.name}`, setup.plan.places.some((p) => p.bindingId) && `its places on ${setup.connectionName}`].filter(Boolean);
    return V.pieces.confirmAction({
      heading: `Stop following ${setup.connectionName}`,
      body: html`<p>${kept.length ? `VERNIMP keeps ${list(kept)}, and a running order or delivery goes on. ` : 'Nothing has been created. '}Steps that have not started yet are not done.</p>`,
      confirm: 'Stop following', done: 'Stopped following.',
      request: () => ['removeSystemSetup', { params: { id: el.dataset.id } }],
      after: () => { location.hash = '#secure'; }, hasKey: false,
    });
  });

  V.secure = { NAME, review, href: (connectionId, { place, names = [], certificate, consumer, team } = {}) => {
    const query = new URLSearchParams();
    if (place) query.set('place', place);
    for (const n of names) query.append('name', n);
    for (const [key, value] of Object.entries({ certificate, consumer, team })) if (value) query.set(key, value);
    return `#secure/system/${encodeURIComponent(connectionId)}${String(query) && '?' + query}`;
  }, drafts, run, approvalWords, reviewFacts, mailMarkup, stepText };
})();
