// Microsoft AD CS: the ordered agents of a CA, the choice of a CA and a template that the agents read
// from Active Directory, and the editor of the CA profile.
(() => {
  'use strict';
  const V = (window.Vernimp = window.Vernimp || {});
  const { $, html, put, chip, when, linkButton, may, toast } = V.ui;
  const { api } = V;

  const POLL = 3000;
  const PATIENCE = 20; // polls, about a minute. A reading that has not ended by then waits for its agent.
  const MAX_AGENTS = 8; // the limit of the server
  const fold = (text) => String(text ?? '').toLowerCase();
  const list = (names) => new Intl.ListFormat('en-GB', { type: 'conjunction' }).format(names);
  const days = (n) => `${n} day${n === 1 ? '' : 's'}`;

  const reports = (h) => h.state === 'active' && h.agent_version && !h.linux && h.connection_profile_id && Date.parse(h.not_after) > V.ui.clock.now();
  /** Windows agents that can take certificate requests: the rule the server applies when a profile is saved. */
  const usable = (hosts) => hosts.filter((h) => reports(h) && h.mode === 'deliver');
  /** Those that lack only the permission. A person looks for them here, so they are named with the way to allow it. */
  const inspecting = (hosts) => hosts.filter((h) => reports(h) && h.mode !== 'deliver');
  const shownName = (h) => h.display_name || h.hostname;
  const allowFirst = (hosts) => hosts.length === 1
    ? html`<a href="#hosts/${encodeURIComponent(hosts[0].id)}">${shownName(hosts[0])}</a> only inspects, so it cannot request certificates. Allow delivery on its page first.`
    : html`${hosts.length} computers only inspect, so they cannot request certificates. Allow delivery on the page of the computer first: ${hosts.slice(0, 3).map((h, i) => html`${i > 0 && ', '}<a href="#hosts/${encodeURIComponent(h.id)}">${shownName(h)}</a>`)}${hosts.length > 3 && html` or another one under <a href="#agents">Agents</a>`}.`;

  // Only a local administrator can allow requests. The console says how, and has no switch for it.
  const ALLOW = html`A local administrator runs <code>VERNIMP-Setup.exe</code> there and chooses <strong>Allow requests</strong>. If setup opens with another page, choose <strong>Certificate requests…</strong> first.`;
  const PERMISSION = {
    off: ['warning', html`Certificate requests are not allowed on this computer yet. ${ALLOW}`],
    invalid: ['warning', 'Its local file adcs-operations.json cannot be used, so it refuses every request.'],
    file: ['', 'Its local file adcs-operations.json limits which CAs and templates it may use.'],
    '': ['', 'This agent version allows only what its local file adcs-operations.json lists.'],
  };

  const limit = (h) => PERMISSION[h.adcs_permission || '']?.[1] || '';
  /** What the computer allows, and how that changes. Empty for an agent that does not report it. */
  const permission = (h) => h.adcs_permission && html`${{ on: 'Allowed', file: 'Limited by a local file', invalid: 'Local file cannot be used', off: 'Not allowed' }[h.adcs_permission]}
    <small>${h.adcs_permission === 'off' ? ALLOW : PERMISSION[h.adcs_permission]?.[1] || 'A local administrator allowed it. The CAs that name this computer decide which templates it uses.'}</small>
    ${h.adcs_permission === 'off' && h.state === 'active' && may('manage') && !api.isSample() && html`<div class="actions">${V.ui.button('Get the setup…', { action: 'agent-downloads', data: { id: h.id, purpose: 'requests' } })}</div>`}`;

  // ---- what the agents read --------------------------------------------------------------------
  /**
   * Joins the readings of several agents. A template is fit only if it is fit for every one of them,
   * so a problem names the agent it belongs to.
   */
  function merge(readings) {
    const authorities = new Map();
    for (const { name, directory } of readings) {
      for (const a of directory.authorities) {
        const ca = authorities.get(fold(a.config)) || { config: a.config, name: a.name, problem: a.problem || '', roots: new Map(), seen: [], templates: new Map() };
        authorities.set(fold(a.config), ca);
        ca.seen.push(name);
        if (a.rootsPem) ca.roots.set(a.rootsPem, { roots: a.roots, environment: a.environment || '' });
        for (const t of a.templates) {
          const known = ca.templates.get(fold(t.name)) || { ...t, problems: [], warnings: [], seen: [] };
          ca.templates.set(fold(t.name), known);
          known.seen.push(name);
          known.clientAuth ||= t.clientAuth;
          known.problems = [...new Set([...known.problems, ...t.problems])];
          known.warnings = [...new Set([...known.warnings, ...t.warnings])];
        }
      }
    }
    const names = readings.map((r) => r.name);
    return [...authorities.values()].map(({ seen, templates, roots, ...ca }) => ({
      ...ca,
      rootsPem: roots.size === 1 ? [...roots.keys()][0] : '',
      ...(roots.size === 1 ? [...roots.values()][0] : { roots: [], environment: '' }),
      problem: roots.size > 1 ? 'The agents read different root certificates for this CA. Paste the right one below.' : roots.size ? '' : ca.problem,
      warnings: names.filter((n) => !seen.includes(n)).map((n) => `${n} does not find this CA.`),
      templates: [...templates.values()].map(({ seen: by, ...t }) => ({
        ...t, warnings: [...t.warnings, ...seen.filter((n) => !by.includes(n)).map((n) => `${n} does not find this template.`)],
      })).sort((a, b) => a.displayName.localeCompare(b.displayName)),
    })).sort((a, b) => a.name.localeCompare(b.name));
  }

  /**
   * A form field for a CA and a template. The names come from Active Directory through the chosen agents.
   * They can always be typed, and the field says why when nothing can be chosen.
   * Its value is {caConfig, template}.
   * @param {object} spec
   *   agents() -> [{id, name}], ca (a fixed CA configuration, then only the template is chosen),
   *   value {caConfig, template}, onChoose(authority, template) -> the words for what it filled in,
   *   devices: judge the templates for SCEP and EST devices instead of servers
   */
  function chooser({ agents, ca = '', value = {}, devices = false, onChoose = () => [] }) {
    let pair = { caConfig: ca || value.caConfig || '', template: value.template || '' };
    let written = pair; // what was typed, kept while the list is shown
    let asked = ''; // 'list' or 'typed' once the person chose
    let filled = [];
    const original = { ...pair };
    const readings = new Map(); // agent id -> { state: loading | none | reading | silent | ready | old | off | failed, directory, readAt, closed, text }

    return function enhance(wrap, _form, show) {
      const base = $('[data-custom]', wrap).id;
      const alive = () => wrap.isConnected;
      const current = () => agents().map((a) => ({ ...a, state: 'loading', ...readings.get(a.id) }));
      const ready = () => current().filter((r) => r.state === 'ready');
      const forDevices = (r) => ({ ...r, directory: { ...r.directory,
        authorities: r.directory.authorities.map((a) => ({ ...a, templates: a.templates.map((t) => ({ ...t, ...t.devices })) })) } });
      const authorities = () => merge(devices ? ready().map(forDevices) : ready()).filter((a) => !ca || fold(a.config) === fold(ca));
      const chosen = (all = authorities()) => {
        const authority = all.find((a) => fold(a.config) === fold(pair.caConfig));
        return { authority, template: authority?.templates.find((t) => fold(t.name) === fold(pair.template)) };
      };
      const entered = () => !!(pair.template || (!ca && pair.caConfig));
      const unchanged = () => fold(pair.caConfig) === fold(original.caConfig) && fold(pair.template) === fold(original.template);

      function mode() {
        const all = current();
        if (!all.length) return entered() ? 'typed' : 'none';
        if (asked === 'typed') return 'typed';
        const found = authorities();
        const { authority, template } = chosen(found);
        if (found.length) return asked === 'list' || !entered() || template || (authority && !pair.template) ? 'list' : 'typed';
        return !entered() && all.some((r) => ['loading', 'reading'].includes(r.state)) ? 'wait' : 'typed';
      }

      async function load(id, start) {
        if (api.isSample()) return;
        const set = (next) => { readings.set(id, next); if (alive()) draw(); };
        const get = () => api.call('adcsDirectory', { params: { id } });
        try {
          if (!start) {
            set({ state: 'loading' });
            const view = await get();
            if (!alive()) return;
            if (!view.supported) return set({ state: 'old' });
            // A computer that takes no requests is not asked for anything. What it read before stays.
            const closed = view.permission === 'off';
            if (view.directory) return set({ state: 'ready', directory: view.directory, readAt: view.readAt, closed });
            if (closed) return set({ state: 'off', closed });
            // Reading changes nothing. It starts by itself only while there is nothing to choose or to keep.
            if (entered()) return set({ state: 'none' });
          }
          set({ state: 'reading' });
          const { jobId } = await api.call('readAdcsDirectory', { params: { id } });
          for (let polls = 1; ; polls += 1) {
            await new Promise((done) => setTimeout(done, POLL));
            if (!alive()) return;
            const job = await api.call('job', { params: { id: jobId } });
            if (!alive()) return;
            if (['queued', 'running'].includes(job.state)) {
              if (polls === PATIENCE) set({ state: 'silent' });
              continue;
            }
            if (job.state !== 'succeeded') {
              const cause = V.causes.of(job);
              return set({ state: 'failed', text: cause?.evidence?.hostReason === 'adcs_directory_unavailable'
                ? 'Check that the computer is joined to the domain and reaches a domain controller.'
                : V.forms.plain(V.causes.sentence(cause, job.error) || 'The reading did not finish') });
            }
            const view = await get();
            return set(view.directory ? { state: 'ready', directory: view.directory, readAt: view.readAt } : { state: 'failed', text: 'The report could not be used.' });
          }
        } catch (error) {
          if (alive()) set({ state: 'failed', text: V.forms.explain(error, { write: false }) });
        }
      }
      const readAgain = () => current().filter((r) => !r.closed && !['old', 'loading', 'reading', 'silent'].includes(r.state)).forEach((r) => load(r.id, true));

      // ---- drawing
      const action = (name, label) => html`<button type="button" id="${base}-${name}" data-adcs="${name}">${label}</button>`;
      const names = (state) => current().filter((r) => r.state === state).map((r) => r.name);
      const progress = () => {
        const busy = [...names('loading'), ...names('reading')];
        return busy.length > 0 && html`<p class="inspect-status" role="status"><span class="spinner" aria-hidden="true"></span>
          Reading CAs and templates through ${list(busy)}. This usually takes less than a minute.</p>`;
      };
      /** One line for each agent that could not read. */
      const troubles = () => {
        const old = names('old');
        const silent = names('silent');
        return html`${silent.length > 0 && html`<p class="notice" role="status"><strong>${list(silent)} ${silent.length === 1 ? 'is' : 'are'} not answering.</strong> The list appears here once ${silent.length === 1 ? 'the agent answers' : 'they answer'}. Until then, enter the ${ca ? 'name' : 'names'}.</p>`}
          ${old.length > 0 && html`<p class="hint">${list(old)} ${old.length === 1 ? 'runs an agent version' : 'run agent versions'} that cannot read Active Directory. Update ${old.length === 1 ? 'the agent' : 'the agents'} to check ${old.length === 1 ? 'its' : 'their'} access.</p>`}
          ${names('off').map((name) => html`<p class="notice" role="status"><strong>Certificate requests are not allowed on ${name} yet.</strong> ${ALLOW} Then open this form again to choose from a list. Until then, enter the ${ca ? 'name' : 'names'}.</p>`)}
          ${current().filter((r) => r.state === 'failed').map((r) => html`<p class="notice" role="alert"><strong>${r.name} could not read Active Directory.</strong> ${r.text}</p>`)}`;
      };
      const canRead = () => current().some((r) => !r.closed && ['none', 'failed', 'ready'].includes(r.state));

      function row(t, i) {
        const facts = [t.name !== t.displayName && t.name, t.validityDays > 0 && `valid for ${days(t.validityDays)}`].filter(Boolean).join(' · ');
        return html`<label class="check" for="${base}-template-${i}"><input type="radio" id="${base}-template-${i}" name="${base}-template" value="${t.name}" ${fold(t.name) === fold(pair.template) && html`checked`} />
          <span>${t.displayName}${facts && html`<small>${facts}</small>`}${[...t.problems, ...t.warnings].map((text) => html`<small class="adcs-warning">${text}</small>`)}</span></label>`;
      }

      function listed() {
        const all = authorities();
        const { authority } = chosen(all);
        const templates = authority?.templates || [];
        // A template that no longer fits stays visible while the profile still uses it.
        const inUse = (t) => fold(authority.config) === fold(original.caConfig) && fold(t.name) === fold(original.template);
        const fit = templates.filter((t) => !t.problems.length || inUse(t));
        const unfit = templates.filter((t) => !fit.includes(t));
        const times = ready().map((r) => r.readAt).sort();
        return html`${!ca && html`<label for="${base}-ca">CA</label>
            <select id="${base}-ca" data-adcs-ca><option value="">Choose…</option>
              ${all.map((a) => html`<option value="${a.config}" ${a === authority && html`selected`}>${a.name} (${a.config.split('\\')[0]})</option>`)}</select>`}
          ${authority?.warnings.map((text) => html`<p class="hint adcs-warning">${text}</p>`)}
          ${authority && html`${!ca && html`<p class="field-legend" id="${base}-templates">Template</p>`}
            ${fit.length ? html`<div class="choices adcs-templates" role="radiogroup" aria-labelledby="${ca ? `${base}-legend` : `${base}-templates`}">${fit.map(row)}</div>`
              : html`<p>${templates.length ? 'No template of this CA fits. The reasons are listed below.' : 'This CA publishes no templates.'}</p>`}
            ${unfit.length > 0 && html`<details class="adcs-unfit" data-adcs-unfit ${(!fit.length || unfitOpen) && html`open`}><summary>${unfit.length} template${unfit.length === 1 ? '' : 's'} that cannot be used</summary>
              <ul class="plain">${unfit.map((t) => html`<li>${t.displayName}${t.name !== t.displayName && html` <small>${t.name}</small>`}${t.problems.map((text) => html`<small>${text}</small>`)}</li>`)}</ul></details>`}
            ${!ca && (authority.roots.length ? html`<p class="field-legend">Root certificate</p>
              ${authority.roots.map((r) => html`<div class="adcs-root"><strong>${r.subject}</strong><small>SHA-256 ${V.ui.fingerprint(r.fingerprint)}</small><small>Valid until ${V.ui.date(r.notAfter)}</small></div>`)}
              ${authority.environment === 'production' && html`<details><summary>This is a test CA</summary>
                <p class="hint">Then list its root as a lab or staging root under Settings → Server settings → Certificate authorities → Roots of internal CAs. ${authority.roots.length > 1 ? 'Enter each value there on its own line. They are' : 'Enter this value there. It is'} the SHA-256 of the public key, not of the certificate.</p>
                ${authority.roots.map((r) => html`<div class="adcs-root"><strong>${r.subject}</strong><code class="break">${r.publicKey}</code></div>`)}</details>`}
              <p class="hint">Compare the fingerprint with your CA before you save. VERNIMP trusts this certificate for this CA.</p>`
              : authority.problem && html`<p class="notice">${authority.problem}</p>`)}`}
          ${templates.length > 0 && html`<p class="hint">The check covers the Enroll permission on the template. The CA can still refuse a request for its own reasons.</p>`}
          ${filled.length > 0 && html`<p class="hint" role="status">Filled in from the template: ${list(filled)}.</p>`}
          ${progress()}${troubles()}
          <p class="hint">Read from Active Directory ${when(times[0])}.${ready().some((r) => r.directory.truncated) && ' The list is incomplete. A name that is missing can be entered.'}</p>
          <div class="actions">${canRead() && action('read', 'Read again')}${action('typed', ca ? 'Enter the name' : 'Enter the names')}</div>`;
      }

      function typed() {
        const found = authorities();
        const all = current();
        const why = !all.length || asked === 'typed' ? ''
          : found.length ? 'These names are not in the list that the agents read.'
          : ready().length ? (ca ? 'The agents do not find this CA in their Active Directory forest.' : 'Active Directory lists no CA in the forest of these agents.')
          : '';
        return html`${why && html`<p class="hint">${why}</p>`}${progress()}${troubles()}
          ${!ca && html`<label for="${base}-config">CA configuration</label>
            <input id="${base}-config" data-adcs-part="caConfig" type="text" value="${pair.caConfig}" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="ca.example.net\\Example Issuing CA" aria-describedby="${base}-config-hint" />
            <p class="hint" id="${base}-config-hint">The server name and the CA name, as certutil -dump shows them under Config.</p>`}
          ${!ca && html`<label for="${base}-name">Template name</label>`}
          <input ${ca && html`aria-label="Template name"`} id="${base}-name" data-adcs-part="template" type="text" value="${pair.template}" autocomplete="off" autocapitalize="off" spellcheck="false" aria-describedby="${base}-name-hint" />
          <p class="hint" id="${base}-name-hint">The internal name of the template, not its display name.</p>
          <div class="actions">${found.length ? action('list', 'Choose from the list') : canRead() && !names('reading').length && action('read', 'Read from Active Directory')}</div>`;
      }

      let unfitOpen = false;
      function draw() {
        const restore = V.ui.rememberFocus?.(wrap);
        const box = $('.adcs-templates', wrap);
        const scroll = box?.scrollTop;
        const view = mode();
        put($('[data-custom]', wrap), html`<div class="adcs-choice">${view === 'none' ? html`<p class="hint">Add an agent first. It reads the CAs and their templates from Active Directory.</p>`
          : view === 'wait' ? html`${progress()}${troubles()}<div class="actions">${action('typed', ca ? 'Enter the name' : 'Enter the names')}</div>`
          : view === 'list' ? listed() : typed()}</div>`);
        const next = $('.adcs-templates', wrap);
        if (next && scroll) next.scrollTop = scroll;
        restore?.(wrap, { preventScroll: true });
      }

      /** Reads through agents that were added, and fills in the only CA there is. */
      function sync() {
        for (const a of agents()) if (!readings.has(a.id)) load(a.id);
        draw();
      }

      function choose(next) {
        pair = { ...pair, ...next };
        const { authority, template } = chosen();
        filled = authority ? onChoose(authority, template) || [] : [];
        show('');
        draw();
      }

      wrap.addEventListener('toggle', (event) => {
        if (event.target.matches('[data-adcs-unfit]')) unfitOpen = event.target.open;
      }, true);
      wrap.addEventListener('input', (event) => {
        const part = event.target.dataset.adcsPart;
        if (part) pair = written = { ...pair, [part]: event.target.value.trim() };
      });
      wrap.addEventListener('change', (event) => {
        if (event.target.matches('[data-adcs-ca]')) choose({ caConfig: event.target.value, template: '' });
        else if (event.target.type === 'radio') choose({ template: event.target.value });
      });
      wrap.addEventListener('click', (event) => {
        const name = event.target.closest('[data-adcs]')?.dataset.adcs;
        if (!name) return;
        if (name === 'read') return readAgain();
        asked = name;
        filled = [];
        show('');
        if (name === 'typed') pair = pair.template ? pair : written;
        else if (!chosen().template) {
          const all = authorities();
          pair = { caConfig: ca || chosen(all).authority?.config || (all.length === 1 ? all[0].config : ''), template: '' };
        }
        draw();
        $('input, select', wrap)?.focus();
      });

      sync();
      return {
        sync,
        read: () => ({ ...pair }),
        problem() {
          const view = mode();
          if (view === 'none') return '';
          if (view === 'wait') return { message: 'Wait until the agent has read Active Directory, or enter the names.', input: $('button', wrap) };
          if (view === 'list') {
            if (!pair.caConfig) return { message: 'Choose a CA.', input: $('[data-adcs-ca]', wrap) };
            const { template } = chosen();
            if (!template || (template.problems.length && !unchanged())) return { message: 'Choose a template.', input: $('input', wrap) || $('[data-adcs]', wrap) };
            return '';
          }
          if (!ca && !/^[^\\]+\\[^\\]+$/.test(pair.caConfig)) return { message: 'Enter the server name, a backslash and the CA name.', input: $('[data-adcs-part=caConfig]', wrap) };
          return pair.template ? '' : { message: 'Enter the template name.', input: $('[data-adcs-part=template]', wrap) };
        },
      };
    };
  }

  // ---- the ordered agents ----------------------------------------------------------------------
  /** A form field for the agents of a CA in the order they are asked. Its value is a list of host IDs. */
  function agentList({ hosts, chosen, known = [] }) {
    const candidates = usable(hosts), readers = inspecting(hosts);
    let ids = [...chosen];
    const hostOf = (id) => hosts.find((h) => h.id === id);
    const nameOf = (id) => { const h = hostOf(id); return h ? h.display_name || h.hostname : known.find((a) => a.id === id)?.name || 'Removed computer'; };
    const agents = () => ids.map((id) => ({ id, name: nameOf(id) }));

    function enhance(wrap, form, show) {
      const base = $('[data-custom]', wrap).id;
      const environment = () => $('[name="environment"]', form)?.value;
      const mismatch = (id) => environment() !== 'production' && hostOf(id) && hostOf(id).environment !== environment();
      function row(id, i) {
        const h = hostOf(id);
        const name = nameOf(id);
        const saved = known.find((a) => a.id === id);
        const [tone, permission] = PERMISSION[h?.adcs_permission || ''] || [];
        const move = (to, label) => html`<button type="button" id="${base}-${label}-${i}" data-adcs-move="${to}" data-id="${id}" aria-label="Move ${name} ${label}">${label === 'up' ? '↑' : '↓'}</button>`;
        return html`<li><div><strong>${name}</strong>
            <small>${h ? html`${V.ui.ENVIRONMENTS[h.environment] || h.environment} · last contact ${when(h.last_seen, { none: 'never' })}` : 'This computer no longer exists.'}</small>
            ${mismatch(id) ? html`<small class="adcs-warning">It belongs to another environment than this CA.</small>` : h && inspecting([h]).length ? html`<small class="adcs-warning">${allowFirst([h])}</small>` : saved?.cause && html`<small class="adcs-warning">Not available now: ${saved.text}</small>`}
            ${h && permission && html`<small class="${tone && 'adcs-warning'}">${permission}</small>`}</div>
          <div class="actions">${i > 0 && move(i - 1, 'up')}${i < ids.length - 1 && move(i + 1, 'down')}
            <button type="button" id="${base}-remove-${i}" data-adcs-remove="${id}" aria-label="Remove ${name}">Remove</button></div></li>`;
      }
      function draw() {
        const restore = V.ui.rememberFocus?.(wrap);
        const free = candidates.filter((h) => !ids.includes(h.id)), locked = readers.filter((h) => !ids.includes(h.id));
        const option = (h, off) => html`<option value="${h.id}" ${off && html`disabled`}>${shownName(h)} (${off ? 'Inspect only' : V.ui.ENVIRONMENTS[h.environment] || h.environment})</option>`;
        put($('[data-custom]', wrap), html`${ids.length > 0 && html`<ol class="adcs-agents">${ids.map(row)}</ol>`}
          ${free.length > 0 && ids.length < MAX_AGENTS && html`<select id="${base}-add" data-adcs-add ${locked.length > 0 && html`aria-describedby="${base}-locked"`} aria-label="${ids.length ? 'Add another agent' : 'Add an agent'}">
            <option value="">${ids.length ? 'Add another agent…' : 'Add an agent…'}</option>
            ${free.map((h) => option(h))}${locked.map((h) => option(h, true))}</select>`}
          ${locked.length > 0 && ids.length < MAX_AGENTS && html`<p class="hint" id="${base}-locked">${allowFirst(locked)}</p>`}`);
        restore?.(wrap, { preventScroll: true });
      }
      const changed = (focus) => {
        draw();
        show('');
        ($(focus, wrap) || $('button, select', wrap))?.focus();
        wrap.dispatchEvent(new Event('change', { bubbles: true }));
      };
      wrap.addEventListener('change', (event) => {
        if (!event.target.matches?.('[data-adcs-add]') || !event.target.value) return;
        ids.push(event.target.value);
        changed('[data-adcs-add]');
      });
      wrap.addEventListener('click', (event) => {
        const move = event.target.closest('[data-adcs-move]');
        const remove = event.target.closest('[data-adcs-remove]');
        if (move) {
          const to = Number(move.dataset.adcsMove);
          const up = to < ids.indexOf(move.dataset.id);
          ids = ids.filter((id) => id !== move.dataset.id);
          ids.splice(to, 0, move.dataset.id);
          // Keep moving the same agent with the same key.
          changed(`#${base}-${up ? 'up' : 'down'}-${to}`);
        } else if (remove) {
          ids = ids.filter((id) => id !== remove.dataset.adcsRemove);
          changed('[data-adcs-add]');
        }
      });
      draw();
      return {
        draw,
        read: () => [...ids],
        problem: () => !ids.length ? { message: 'Add at least one agent.', input: $('[data-adcs-add]', wrap) }
          : ids.some(mismatch) ? 'Use agents of the same environment as this CA.' : '',
      };
    }
    return { enhance, agents };
  }

  /** The availability of the agents of a CA, for the list of certificate authorities. */
  function availability({ agents = [] }) {
    const blocked = agents.filter((a) => a.cause);
    const one = agents.length === 1;
    return html`${!blocked.length ? chip('success', one ? 'Agent ready' : `${agents.length} agents ready`)
      : blocked.length === agents.length ? chip('error', one ? 'Agent not available' : 'No agent available')
      : chip('warning', `${blocked.length} of ${agents.length} agents not available`)}
      ${blocked.map((a) => html`<small><a href="#hosts/${encodeURIComponent(a.id)}">${a.name}</a>: ${a.cause === 'adcs_permission_off' ? PERMISSION.off[1] : a.text}</small>`)}`;
  }

  // ---- the editor ------------------------------------------------------------------------------
  V.views['settings-ca-adcs'] = {
    base: '#settings/ca',
    title: ({ id } = {}) => id ? 'Edit Microsoft AD CS' : 'Add Microsoft AD CS',
    description: 'Windows agents request the certificates from your CA with their computer accounts.',
    opener: ({ id } = {}) => `#settings/ca/adcs/${id || 'new'}`,
    wide: true,
    async load({ id } = {}) {
      const [{ caProfiles }, { hosts }] = await Promise.all([api.call('caProfiles'), api.call('hosts')]);
      return { hosts, profile: id ? caProfiles.find((p) => p.id === id && p.adcs) : null };
    },
    unavailable: ({ profile }, { id } = {}) => id && !profile && html`<p>This AD CS profile no longer exists.</p>`,
    bind(root, { hosts = [], profile = null } = {}, _route, { host = $('#form-host', root), labelledBy, onSaved, onCancel } = {}) {
      if (!host) return;
      const settings = profile?.adcs || {};
      const active = usable(hosts);
      if (!active.length && !profile) {
        const readers = inspecting(hosts);
        put(host, html`<p>AD CS needs a domain-joined Windows computer with the VERNIMP agent. ${readers.length ? allowFirst(readers) : 'Add the computer, allow delivery and wait for its first check-in.'}</p>
          <div class="actions">${readers.length === 1 ? linkButton(`Open ${shownName(readers[0])}`, `#hosts/${encodeURIComponent(readers[0].id)}`) : linkButton('Open Agents', '#agents')}</div>`);
        return;
      }
      const agents = agentList({ hosts, known: settings.agents, chosen: settings.hostIds || (active.length === 1 ? [active[0].id] : []) });
      const set = (name, value) => {
        const input = $(`[name="${name}"]`, host);
        if (input.type === 'checkbox') input.checked = value;
        else input.value = value;
      };
      // The environment of these trust anchors on this server, as far as the server said it.
      let known = {};
      const same = (a = '', b = '') => a.replace(/\s/g, '') === b.replace(/\s/g, '');
      const requiredBy = (v) => known.environment && same(v.issuerRootsPem, known.roots) ? known.environment : '';
      const environmentNote = (value, label, text) => ({ name: `environment-${value}`, type: 'display', flag: false, label, value: text, showWhen: (v) => requiredBy(v) === value });
      const fits = (v, all, required = requiredBy(all)) => !required || [required, 'production'].includes(v) ? '' : `Choose ${[...new Set([V.ui.ENVIRONMENTS[required], 'Production'])].join(' or ')} for this CA.`;
      const parts = {};
      const keep = (name, enhance) => (...args) => (parts[name] = enhance(...args));
      const right = { column: 'right' };
      V.forms.mount(host, {
        id: 'adcs-form', labelledBy, submit: profile ? 'Save changes' : 'Add CA', onCancel, columns: !!onCancel,
        fields: [
          { name: 'name', label: 'Name', type: 'text', required: true, value: profile?.name },
          { ...V.settingsFields.environment(profile?.environment), validate: fits },
          environmentNote('production', 'This CA counts as production', 'Its root certificate is not listed as a lab or staging root on this server. Each certificate needs an approval. For a test CA, list the public key of its root under Settings → Server settings → Certificate authorities → Roots of internal CAs. If the agent read this CA, the value is under “This is a test CA” below its root certificate.'),
          environmentNote('staging', 'This CA belongs to staging', 'Its root certificate is listed as a staging root on this server.'),
          environmentNote('lab', 'This CA belongs to the lab', 'Its root certificate is listed as a lab root on this server.'),
          { name: 'hostIds', label: 'Windows agents', type: 'custom', required: true, enhance: keep('agents', agents.enhance),
            hint: 'The first available agent sends the request. The next one takes over only when it is certain that the CA has not received it.' },
          { ...right, name: 'pair', label: 'CA and template', type: 'custom', required: true, enhance: keep('chooser', chooser({
            agents: agents.agents, value: settings,
            onChoose(authority, template) {
              const done = [];
              $('[data-field="issuerRootsPem"]', host).hidden = false;
              if (authority.rootsPem) { set('issuerRootsPem', authority.rootsPem); done.push('trust anchor'); }
              known = { roots: authority.rootsPem, environment: authority.environment };
              const environment = $('[name="environment"]', host);
              if (known.environment && ![known.environment, 'production'].includes(environment.value)) {
                environment.value = known.environment;
                for (const type of ['input', 'change']) environment.dispatchEvent(new Event(type, { bubbles: true }));
              }
              if (template) {
                set('renewalDays', template.renewalDays || 0);
                set('allowClientAuth', template.clientAuth);
                done.push('renewal period', 'client authentication');
              }
              return template ? done : [];
            },
          })) },
          { name: 'allowedNames', group: 'Allowed names', groupHint: 'VERNIMP requests certificates from this CA only for these names. Fill in at least one of the two lists.',
            label: 'Allowed DNS names', type: 'list', flag: false, rows: 3, value: settings.allowedNames || [], hint: 'One exact name per line. Enter a wildcard explicitly to allow it.' },
          // The server wants 1 to 256 in both lists together. The second one says so: whoever leaves the first can still fill it in.
          { name: 'allowedSuffixes', group: 'Allowed names', label: 'Allowed DNS suffixes', type: 'list', flag: false, rows: 3, value: settings.allowedSuffixes || [],
            hint: 'One suffix per line. A suffix allows its subdomains. Enter the suffix itself under Allowed DNS names to allow it too.',
            validateEmpty: true, live: true, validateWith: 'allowedNames', validate(suffixes, all) {
              const count = suffixes.length + all.allowedNames.length;
              return !count ? 'Enter at least one DNS name or one suffix.' : count > 256 ? `Enter at most 256 names and suffixes together. There are ${count}.` : '';
            } },
          { ...right, name: 'renewalDays', label: 'Template renewal period in days', type: 'number', min: 0, max: 3650, value: settings.renewalDays || 0, hint: 'Use 0 for timing based on the issued certificate lifetime.' },
          { ...right, name: 'allowClientAuth', label: 'Allow client authentication', type: 'checkbox', value: !!settings.allowClientAuth,
            hint: 'Needed when the template adds client authentication. Use a dedicated template for this.' },
          { ...right, name: 'issuerRootsPem', label: 'Trust anchors (PEM)', type: 'textarea', mono: true, rows: 5, required: true, requiredText: 'Enter the trust anchors.', value: profile?.issuerRootsPem,
            // Choosing a CA fills them in, so nobody is asked for them before.
            showWhen: (v) => !!(profile || v.pair?.caConfig || v.issuerRootsPem),
            hint: 'The self-signed root certificate of the CA, from -----BEGIN CERTIFICATE----- on. Choosing a CA above fills it in.' },
        ],
        onChange(_values, name) {
          if (name === 'environment') parts.agents.draw();
          if (name === 'hostIds') parts.chooser.sync();
        },
        async onSubmit({ pair, ...v }, { keyFor }) {
          const body = { ...v, ...pair, renewalDays: v.renewalDays || 0 };
          try {
            return await (profile ? api.call('updateAdcsProfile', { params: { id: profile.id }, body })
              : api.call('createAdcsProfile', { body, idempotencyKey: keyFor(body) }));
          } catch (error) {
            if (error.cause?.code === 'ca_environment_required') {
              error.field = 'environment';
              known = { roots: v.issuerRootsPem, environment: error.cause.evidence?.environment };
            } else if (/trust anchor/i.test(error.message)) error.field = 'issuerRootsPem';
            throw error;
          }
        },
        onSuccess(result, _values, submitter) {
          toast(profile ? 'CA profile saved.' : 'CA added.', { tone: 'success', carry: true });
          return onSaved?.(result || { id: profile?.id }, submitter);
        },
      });
    },
  };

  // The dialog submits the digest of a source that the server discovered.
  // Never send an editable address to a scheduled job.
  function listSource(v, multi) {
    const field = (label, text) => text && html`<div><dt>${label}</dt><dd>${V.parts.copy(text, label)}</dd></div>`;
    const pending = v.enabled && !v.read && !v.problem && !v.needsReview;
    const state = !v.enabled ? chip('neutral', 'Checks are off')
      : pending ? chip('info', 'Waiting for the first read')
      : v.unknownSince ? html`${chip('warning', 'Unknown')}<span>since ${when(v.unknownSince)}</span>`
      : html`<strong>List ${v.number}</strong><span>· Published ${when(v.published)}</span>`;
    const details = html`<dl class="definition">
      ${field('Full list', v.base)}${field('Delta list', v.delta)}
      ${field('Issuer SHA-256', v.signer)}
      ${v.unread?.map((address) => field('Not read yet', address))}
      ${v.read && html`<div><dt>Last successful read</dt><dd>${when(v.read)}</dd></div>`}
      ${v.baseNumber && v.baseNumber !== v.number && html`<div><dt>Full list number</dt><dd>${v.baseNumber}</dd></div>`}
      ${v.nextRead && html`<div><dt>Next read</dt><dd>${Date.parse(v.nextRead) <= V.ui.clock.now() ? 'Due now' : when(v.nextRead)}</dd></div>`}
    </dl>`;
    return html`<section data-source="${v.key || ''}">
      ${multi && html`<h3>${v.key ? 'CA key ' + v.key.slice(0, 12) : 'Certificate issuer'}</h3>`}
      <p class="adcs-list-state break">${state}</p>
      ${v.nextUpdate && html`<p>${v.unknownSince ? 'Last list ' + v.number + ' was valid until' : 'List valid until'} ${when(v.nextUpdate)}</p>`}
      ${v.deltaMissing && !v.unknownSince && html`<p>Only the full list counts. ${!v.delta || v.needsReview
        ? 'Changes since publication are in a delta list that is not read yet.'
        : 'No current delta list is available.'}</p>`}
      ${v.failedSince && html`<p>Last read failed since ${when(v.failedSince)}.</p>`}
      ${v.enabled && !pending && !v.needsReview && v.nextRead && Date.parse(v.nextRead) <= V.ui.clock.now() && html`<p>Waiting for the next read…</p>`}
      ${v.problem && html`<p class="notice break">${v.problem}</p>`}
      ${!v.problem && v.unknownSince && !pending && html`<p class="notice">Check the server clock and ask the CA administrator for a current list.</p>`}
      ${v.enabled && !v.needsReview && !v.problem
        ? html`<details class="destination" data-addresses><summary>List addresses, issuer and schedule</summary>${details}</details>`
        : html`${v.review && (!v.enabled || v.needsReview) && html`<p>Compare the issuer and HTTP addresses with the CA’s publication settings before scheduling reads.</p>`}${details}`}
      ${v.lower && html`<details class="destination" data-lower>
        <summary>Accept the lower number…</summary>
        <p class="break">The ${v.lower.kind === 'delta' ? 'delta' : 'full'} list went from ${v.lower.previous} to ${v.lower.number}.
          Confirm the restored publication with the CA administrator. An older copy could omit recent changes.</p>
        <dl class="definition">${field('Signed content SHA-256', v.lower.digest)}</dl>
        <p>This records your decision in History. The server will check this exact publication again. Permanent revocations stay recorded.</p>
        <div class="actions"><button type="button" data-cancel>Cancel</button>
          <button type="button" data-accept>Accept list ${v.lower.number}</button></div>
      </details>`}
      <div class="actions">
        ${v.enabled && html`<button type="button" data-off>Turn off checks</button>`}
        ${v.enabled && v.review && !v.needsReview && html`<button type="button" data-read>Read now</button>`}
        ${v.review && (!v.enabled || v.needsReview) && html`<button type="button" class="primary" data-on>${v.enabled ? 'Use these addresses' : 'Turn on checks'}</button>`}
      </div>
    </section>`;
  }

  function listEvidence(rows, multi) {
    const state = (c) => {
      if (c.state === 'proven') return html`<div class="adcs-list-state">${chip('error', c.held ? 'On the list · On hold' : 'On the list')}</div>
        <small>Since ${when(c.since)}${c.listNumber && ' · List ' + c.listNumber}</small>
        ${c.future && html`<small>Revocation date in the future. Compare the CA and server clocks.</small>`}`;
      if (c.state === 'not_listed') return html`Not on the list of ${when(c.since)}`;
      return html`${chip('warning', 'Unknown')}<small>Check the issuer and serial number at the CA.</small>`;
    };
    return html`<dl class="definition adcs-list-certificates">${rows.map((c) => html`<div>
      <dt class="break">${c.name}<small>${V.parts.copy(c.serial, 'serial number of ' + c.name)}</small>
        ${multi && c.key && html`<small>CA key ${c.key.slice(0, 12)}</small>`}</dt>
      <dd>${state(c)}</dd></div>`)}</dl>`;
  }

  function listStatus(v, offset, sources) {
    const multi = sources.length > 1;
    const show = v.listed || sources.some((s) => s.enabled && (s.read || s.failedSince));
    const rows = show ? v.certificates || [] : [];
    const count = v.listed.toLocaleString('en-GB') + ' of ' + v.total.toLocaleString('en-GB') + ' on the list'
      + (v.unknown ? ' · ' + v.unknown.toLocaleString('en-GB') + ' unknown' : '');
    const leading = rows.filter((c) => c.state === 'proven');
    const others = rows.filter((c) => c.state !== 'proven');
    return html`${show ? html`<h3 data-count tabindex="-1">${count}</h3>` : ''}
      ${leading.length > 0 && listEvidence(leading, multi)}
      ${sources.map((s) => listSource(s, multi))}
      <p>Checks don’t stop renewal or delivery. For a revoked device certificate, use <strong>Mark as revoked…</strong> under Enrollments.</p>
      ${others.length > 0 && html`<h3>${leading.length ? 'More certificates' : 'Certificates'}</h3>
        ${listEvidence(others, multi)}`}
      ${offset > 0 && !rows.length && html`<p>No certificates on this page.</p>`}
      <div class="dialog-footer">
        <button type="button" data-refresh class="footer-lead">Reload status</button>
        ${offset > 0 && html`<button type="button" data-page="${offset - 20}">Previous</button>`}
        ${v.more && html`<button type="button" data-page="${offset + 20}">Next</button>`}
      </div>`;
  }

  function revocationList({ id, name }) {
    const root = V.ui.openModal(html`<h2 id="modal-title" tabindex="-1">Revocation list for ${name}</h2>
      <div role="status" class="visually-hidden" data-announcement></div>
      <div data-list-view><p>Loading the last observation…</p></div>`);
    const view = $('[data-list-view]', root);
    const notice = $('[data-announcement]', root);
    const dialog = root.closest('dialog');
    const open = () => V.ui.stillOpen(view);
    let timer;
    dialog?.addEventListener('close', () => clearTimeout(timer), { once: true });
    $('#modal-title', root).focus();

    async function show(offset, body, focus, attempts = body?.enabled ? PATIENCE : 0) {
      if (!open() || view.hasAttribute('aria-busy')) return;
      clearTimeout(timer);
      view.setAttribute('aria-busy', 'true');
      notice.textContent = body ? 'Saving the change…' : 'Loading the last observation…';
      let saving = !!body;
      try {
        if (body) await api.call('setAdcsRevocationList', { params: { id }, body });
        if (!open()) return;
        saving = false;
        const v = await api.call('adcsRevocationList', { params: { id }, query: { offset } });
        if (!open()) return;
        const sources = [v, ...(v.otherSources || [])];
        const shown = [...view.querySelectorAll('[data-addresses][open]')].map((el) => el.closest('[data-source]').dataset.source);
        const active = document.activeElement;
        if (!focus && view.contains(active)) {
          focus = active.hasAttribute('data-refresh') ? '[data-refresh]' : active.hasAttribute('data-read') ? '[data-read]' : '[data-count]';
        }
        put(view, listStatus(v, offset, sources));
        const pending = sources.some((s) => s.enabled && s.nextRead && Date.parse(s.nextRead) <= V.ui.clock.now());
        const summary = $('[data-count]', view)?.textContent || $('[data-source] .adcs-list-state', view)?.textContent;
        notice.textContent = (pending ? 'Waiting for a read. ' : '') + summary + (offset ? '. Page ' + (offset / 20 + 1) : '');
        for (const b of view.querySelectorAll('[data-page]')) b.onclick = () => show(Number(b.dataset.page), null, '[data-count]');
        view.querySelectorAll('[data-source]').forEach((section, i) => {
          const s = sources[i];
          const update = (changes) => show(0, { enabled: true, key: s.key, review: s.review, ...changes }, '[data-refresh]');
          if (shown.includes(s.key) && $('[data-addresses]', section)) $('[data-addresses]', section).open = true;
          $('[data-on]', section)?.addEventListener('click', () => update({}));
          $('[data-off]', section)?.addEventListener('click', () => show(0, { enabled: false, key: s.key }, '[data-refresh]'));
          $('[data-read]', section)?.addEventListener('click', () => show(offset, { enabled: true, key: s.key, review: s.review, readNow: true }, '[data-read]'));
          $('[data-accept]', section)?.addEventListener('click', () => update({ acceptLower: s.lower.review }));
          $('[data-cancel]', section)?.addEventListener('click', () => {
            $('[data-lower]', section).open = false;
            $('[data-lower] summary', section).focus();
          });
        });
        if (focus) {
          const scope = body?.key && focus === '[data-read]' ? [...view.querySelectorAll('[data-source]')].find((s) => s.dataset.source === body.key) : view;
          const control = (scope && $(focus, scope)) || $('[data-refresh]', view);
          control.focus({ preventScroll: true });
          if (focus === '[data-count]' || body && !body.readNow) dialog.scrollTop = 0;
        }
        const expiry = Math.min(...sources.filter((s) => s.nextUpdate && !s.unknownSince).map((s) => Date.parse(s.nextUpdate) - V.ui.clock.now()));
        const wait = pending && attempts > 0 ? Math.min(POLL, expiry) : expiry;
        if (Number.isFinite(wait)) timer = setTimeout(() => show(offset, null, null, attempts - 1), Math.min(2147483647, Math.max(1000, wait)));
      } catch (error) {
        if (!open()) return;
        put(view, html`<p role="alert" class="notice break">${saving ? 'Couldn’t confirm the change.' : 'Couldn’t load the list.'}
          ${V.forms.explain(error)} Reload the status to see the current setting.</p>
          <div class="dialog-footer"><button type="button" data-refresh>Reload status</button></div>`);
        $('[data-refresh]', view).focus();
      } finally {
        view.removeAttribute('aria-busy');
      }
      $('[data-refresh]', view).onclick = () => show(offset, null, '[data-refresh]');
    }
    return show(0);
  }

  V.adcs = { merge, chooser, agentList, availability, usable, permission, limit, revocationList };
})();
