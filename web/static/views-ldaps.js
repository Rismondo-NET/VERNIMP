// A read-only work list. Use enrollment and connection IDs for every join.
// Neither a DNS name, an NTDS candidate nor a local observation establishes a live match.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, model, ui } = V;
  const { html, title, panel, table, when, may, clock, day, linkButton } = ui;
  const groups = {
    fix: 'Needs attention', running: 'In progress', setup: 'Set up LDAPS',
    change: 'Review certificate change', verify: 'Check live', done: 'Verified and trusted',
    unknown: 'LDAPS not confirmed',
  };
  const path = '#hosts?show=ldaps';
  const groupOf = (value) => Object.hasOwn(groups, value) ? value : '';
  const route = (group) => path + (group ? '&group=' + group : '');
  const digest = (fp) => /^[a-f0-9]{64}$/i.test(fp || '') ? fp.toLowerCase() : '';
  const active = (job) => ['queued', 'running'].includes(job?.state);
  const old = (iso, now) => !(Date.parse(iso) <= now && now - Date.parse(iso) < day);
  const timestamp = (iso) => Number.isFinite(Date.parse(iso)) ? when(iso) : 'Time unknown';
  const hasRole = (roles) => roles?.split('+').includes('ldaps');
  const canRead = () => !!V.app.session?.user && !V.app.expired && may('read');

  // A failed read is never an empty inventory. Keep unrelated hosts usable, but
  // let the shell handle expired sessions and the platform update hold.
  async function read(name, params) {
    try {
      return await api.call(name, { params });
    } catch (error) {
      if (error.status === 401 || error.updateHold) throw error;
      return null;
    }
  }

  async function load(token) {
    const user = V.app.session.user;
    const current = () => token === V.current.token && canRead() && user === V.app.session.user;
    const [{ hosts }, { consumers }, { connectionProfiles }, { adapters }, history] = await Promise.all([
      api.call('hosts'), api.call('consumers'), api.call('connectionProfiles'), api.call('adapters'), read('jobs'),
    ]);
    const jobs = [...(history?.jobs || [])].sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
    const enrolled = hosts.filter(h => ['active', 'suspended'].includes(h.state));
    const windows = enrolled.filter(h => !h.linux);
    const results = [];
    let cursor = 0;
    async function next() {
      while (cursor < windows.length && current()) {
        const index = cursor++;
        const host = { ...windows[index] };
        const id = host.connection_profile_id;
        const profile = id && connectionProfiles.find(p => p.id === id);
        const manifest = profile && adapters.find(a => a.type === profile.adapter);
        const supported = manifest?.capabilities?.async_external_actor && manifest.binding_kinds?.some(k => k.kind === 'ldaps');
        const unique = id && enrolled.filter(h => h.connection_profile_id === id).length === 1;
        const observations = await read('hostInventory', { id: host.id });
        const record = { host, services: [], bindings: [] };
        if (observations?.host_id === host.id) host.observations = observations;
        else record.error = 'Could not read the saved inventory.';
        if (!unique || !supported || profile.environment !== host.environment) {
          record.error = 'Check the computer and its connection.';
        } else {
          const recent = jobs.find(j => j.kind === 'preflight_binding' && j.subjectType === 'worker_host' && j.subjectId === host.id);
          for (const summary of consumers.filter(c => c.connectionProfileId === id)) {
            if (!current()) return;
            const c = await read('consumer', { id: summary.id });
            if (!c || c.id !== summary.id || c.connectionProfileId !== id || c.adapterType !== profile.adapter ||
                c.environment !== host.environment || c.agentPlatform === 'linux' || !Array.isArray(c.bindings)) {
              record.error = 'A system changed or could not be read. Refresh before continuing.';
              continue;
            }
            record.services.push({ id: c.id, name: c.name });
            const consumer = { ...c, worker: host, manifest };
            for (const b of c.bindings.filter(b => b.kind === 'ldaps')) {
              const item = { consumer, b };
              record.bindings.push(item);
              const job = jobs.find(j => j.kind === 'initialize_binding' && j.subjectType === 'binding' && j.subjectId === b.id);
              const delivery = model.bindingDelivery(b);
              const replaced = Date.parse(delivery?.updatedAt) > Date.parse(job?.updatedAt) ||
                Date.parse(recent?.createdAt) > Date.parse(job?.updatedAt);
              if (active(job) || (!replaced && ['failed', 'needs_attention'].includes(job?.state))) item.selection = job;
              // The jobs list identifies only the host. The saved-result endpoint
              // checks the exact place. Never try earlier jobs until one fits.
              if (!recent || !V.firstSetup.supported(consumer, b) || !V.firstSetup.relevant(b) || b.placeProblem ||
                  b.params?.dc_fqdn?.toLowerCase() !== host.hostname.toLowerCase() || active(item.selection)) continue;
              if (!current()) return;
              const view = await read('bindingPreflightResult', { id: c.id, bindingId: b.id, jobId: recent.id });
              if (view?.jobId === recent.id && view.hostId === host.id && view.consumerId === c.id && view.bindingId === b.id)
                item.check = view;
              else item.unavailable = true;
            }
          }
        }
        results[index] = record;
      }
    }
    await Promise.all(Array.from({ length: Math.min(windows.length, 4) }, next));
    if (!current()) return null;
    const now = clock.now();
    const rows = results.map(record => describe(record, now, !history)).filter(Boolean);
    return { rows: rows.sort((a, b) => a.host.hostname.localeCompare(b.host.hostname)), jobsMissing: !history };
  }

  function roleNote(h) {
    const report = h.windows_role_report;
    if (h.state === 'suspended') return 'Computer paused after restore.';
    if (report === 'blocked') return 'Windows service delivery blocked locally.';
    if (h.mode !== 'deliver') return 'Inspect only. Delivery is disabled.';
    if (!report) return 'LDAPS permission not reported.';
    if (h.windows_roles && report !== 'managed:' + h.windows_roles) return 'Waiting for the agent to confirm saved roles.';
    return hasRole(report.split(':')[1]) ? '' : 'LDAPS delivery is not enabled.';
  }

  function describe(record, now, jobsMissing) {
    const { host: h, bindings, services, error } = record;
    const inspection = model.windowsInspection(h);
    const coverage = inspection.coverage.ldaps;
    const uses = inspection.uses.filter(u => u.provider === 'ldaps');
    // A read can outlive its binding. Keep it separate from listener evidence.
    const reads = (h.observations?.bindings || []).filter(r => r.kind === 'read_binding' &&
      r.binding?.kind === 'ldaps' && r.binding.params?.dc_fqdn?.toLowerCase() === h.hostname.toLowerCase());
    const readBack = reads.length === 1 && reads[0];
    const evidence = bindings.length || uses.length || reads.length || hasRole(h.windows_roles) ||
      hasRole(h.windows_role_report?.split(':')[1]) || ['read', 'partial', 'truncated'].includes(coverage);
    if (!evidence && !error && coverage === 'absent') return null;
    const listener = uses.filter(u => u.place?.toLowerCase() === 'local tls ' + h.hostname.toLowerCase() + ':636');
    const local = listener.length === 1 && digest(listener[0].fingerprint);
    const role = roleNote(h);
    const problem = error || (coverage === 'absent' && 'The last inspection found no LDAPS service.') ||
      (h.state !== 'active' && role) || (!h.hostname.includes('.') && 'The computer needs a full DNS name.');
    // Keep only names for observed leaves, not the entire certificate store of every machine.
    const fingerprints = new Set([local, digest(readBack?.result?.fingerprint)]);
    for (const { b, check } of bindings) {
      fingerprints.add(digest(check?.facts?.probe?.fingerprint));
      for (const e of b.endpoints || []) fingerprints.add(digest(e.servedFingerprint));
    }
    const leaves = h.observations?.inventory?.result?.certificates?.filter(x =>
      digest(x.fingerprint) && fingerprints.has(digest(x.fingerprint)));
    const row = { host: { id: h.id, hostname: h.hostname, display_name: h.display_name, environment: h.environment,
      connection_profile_id: h.connection_profile_id, mode: h.mode, windows_role_report: h.windows_role_report,
      supportsBindingInitialization: h.supportsBindingInitialization },
      role, coverage, at: inspection.at, stale: old(inspection.at, now), local, leaves, services, problem,
      selection: digest(readBack?.result?.fingerprint), selectedAt: readBack?.observed_at };
    if (!evidence) return { ...row, group: 'unknown', problem: error || 'Inspect the computer to identify its services.' };
    if (!bindings.length) {
      const review = problem || (h.windows_role_report === 'blocked' && role) || (row.stale && 'Inspect the computer again before setting up LDAPS.') ||
        (coverage !== 'read' && 'Inspection incomplete. Review the computer before adding a place.');
      return { ...row, group: review ? 'fix' : 'setup', problem: review };
    }
    row.items = bindings.map(item => step(item, row, now, jobsMissing));
    row.group = Object.keys(groups).find(key => row.items.some(item => item.group === key));
    return row;
  }

  function step({ consumer: c, b, check, selection, unavailable }, row, now, jobsMissing) {
    const { host, problem, role } = row;
    const d = model.bindingDelivery(b);
    const latest = b.versions?.[0];
    const binding = `#consumers/${encodeURIComponent(c.id)}?binding=${encodeURIComponent(b.id)}`;
    const evidence = model.dependencyEvidence(b, now);
    const e = b.endpoints?.length === 1 && b.endpoints[0];
    const endpoint = e && e.bindingId === b.id && e.port === 636 && e.host?.toLowerCase() === host.hostname.toLowerCase() &&
      (e.sni || e.host).toLowerCase() === host.hostname.toLowerCase();
    const live = endpoint ? evidence.liveCheck(e) : {};
    const result = { name: c.name, paused: c.paused, b, check, binding, probe: live.probe, issue: live.problem,
      stale: !!live.probe && old(live.probe.checkedAt, now) };
    const plan = (group, note, label = 'Review binding', href = binding) => ({ ...result, group, note, label, href });
    const job = (j, note) => plan(active(j) ? 'running' : 'fix', note, 'Open job', '#jobs/' + encodeURIComponent(j.id));
    if (b.placeProblem || b.params?.dc_fqdn?.toLowerCase() !== host.hostname.toLowerCase())
      return plan('fix', b.placeProblem?.summary || 'Check the exact domain controller name on the binding.');
    if (d && ((d.consumerId && d.consumerId !== c.id) || (d.certificateId && d.certificateId !== b.certificateId)))
      return plan('fix', 'Delivery details changed. Refresh and review this binding.');
    if (problem) return plan('fix', problem, 'Review computer', '');
    if (b.unresolvedImport) return plan('fix', 'Resolve the uncertain import before continuing.');
    if (selection) return job(selection, active(selection) ? 'Selecting the current certificate.' : 'Selection stopped. Review the original job.');
    if (model.isActive(b.deployment)) return plan('running', 'Delivery or rollback in progress.', 'Follow delivery', '#deployments/' + encodeURIComponent(b.deployment.id));
    const stopped = V.firstSetup.stoppedFor(c, b);
    if (d && (model.superseded(d) || evidence.rollback || (!stopped && d.state !== 'succeeded')))
      return plan('fix', model.bindingLabel(b)[1] + '. Review the last delivery.');
    const pending = V.firstSetup.pendingCheckMessage(check, host.hostname);
    if (pending) return plan('running', pending, 'Open job', '#jobs/' + encodeURIComponent(check.jobId));
    if (!latest || Date.parse(latest.notAfter) <= now)
      return plan('fix', 'No valid version for delivery.', 'Open certificate', '#certificates/' + encodeURIComponent(b.certificateId));
    if (c.paused) return plan('fix', 'Scheduling paused.', 'Open system', '#consumers/' + encodeURIComponent(c.id));
    // Setup can still be checked in Inspect only. Nothing here changes mode or roles.
    if (role && (host.mode !== 'inspect' || host.windows_role_report === 'blocked' || (d && !stopped)))
      return plan('fix', role, 'Review computer', '');
    if (!d || stopped || d.mode === 'import') {
      if (!V.firstSetup.supported(c, b)) return plan('fix', 'First setup is unavailable for this binding.');
      if (host.supportsBindingInitialization === false) return plan('fix', 'Review the Windows agent version.', 'Review computer', '');
      const admin = V.firstSetup.canCheck();
      const setup = admin ? V.firstSetup.href(c.id, b.id) : binding;
      const review = (group, note, saved = false) => plan(group, note, admin ? (saved ? 'Review saved check' : 'Open LDAPS setup') : 'View binding',
        saved && admin ? setup + '&check=' + encodeURIComponent(check.jobId) : setup);
      if (unavailable || jobsMissing) return review('fix', 'Could not confirm the last setup check. Refresh the overview.');
      if (!check) return review(stopped && !stopped.waiting ? 'fix' : 'setup', stopped?.note || 'Check port 636 and NTDS Personal before delivery.');
      if (check.status === 'failed') return review('fix', check.failure?.sentence || 'The last setup check failed.', true);
      const target = stopped?.waiting ? b.versions.find(v => v.id === d.versionId && v.number === d.versionNumber && v.fingerprint === d.versionFingerprint) : latest;
      if (check.status !== 'observed' || check.stale !== false || check.superseded !== false ||
          !(Date.parse(check.observedAt) <= now && now - Date.parse(check.observedAt) <= 3600000) ||
          !target || target.id !== check.versionId || !digest(check.target) || check.target !== target.fingerprint)
        return review('setup', 'Check again. The saved check is out of date or for another version.');
      // Reuse the setup dialog’s checks for the key link, selection and consent.
      // Only show its conclusion. Opening this list never runs a dialog action.
      const flow = V.firstSetup.newFlow(c, b);
      flow.versionId = check.versionId;
      const decision = V.firstSetup.decide(flow, check);
      return review(decision.delivery ? 'change' : ['warning', 'error'].includes(decision.tone) ? 'fix' : 'setup',
        decision.title, true);
    }
    if (d.versionNumber < latest.number) return plan('change', `Version ${latest.number} is available. Last delivery used version ${d.versionNumber}.`, 'Review delivery');
    if (d.versionNumber !== latest.number || d.versionId !== latest.id || d.certificateId !== b.certificateId ||
        !digest(d.versionFingerprint) || d.versionFingerprint !== latest.fingerprint)
      return plan('fix', 'The delivery no longer matches the intended version.');
    if (!endpoint) return plan('fix', 'Confirm the binding endpoint and TLS name on port 636.');
    if (Date.parse(e.servedNotAfter) <= now) return plan('fix', 'The observed certificate has expired. Review the binding.');
    if (e.error || e.fingerprintMatch === false || (e.servedFingerprint && e.servedFingerprint !== d.versionFingerprint) ||
        (e.configuredFingerprint != null && e.configuredFingerprint !== d.versionFingerprint))
      return plan('fix', 'The live check failed or the certificate differs. Review the binding.');
    if (!model.bindingVerified(b) || b.verification === 'none' || live.problem || old(e.checkedAt, now) ||
        (row.selection && Date.parse(row.selectedAt) > Date.parse(e.checkedAt) && row.selection !== digest(e.servedFingerprint)) ||
        (row.local && Date.parse(row.at) > Date.parse(e.checkedAt) && row.local !== digest(e.servedFingerprint)))
      return plan('verify', 'A current server check is needed.', may('deploy') ? 'Open live check' : 'View binding');
    if (e.chainResult !== 'trusted' || e.nameMatch !== true)
      return plan('fix', 'Fingerprint matches. Review chain trust and the TLS name.');
    return plan('done', 'Fingerprint and TLS name match. Chain trusted.', 'View binding');
  }

  function leaf(row, item, fp, name, source, at) {
    const hash = digest(fp);
    if (!hash) return '';
    const version = ui.namedVersion(item?.b.versions, hash);
    const details = row.leaves?.find(x => digest(x.fingerprint) === hash)?.details;
    const label = name || version?.leafNames?.commonName || details?.friendly_name || details?.common_name || details?.dns_names?.[0];
    return html`<div class="break"><strong>${label || (version ? item.b.certificateName : 'Unnamed leaf')}</strong>${version && ` · Version ${version.number}`}
      <small>${source} · ${timestamp(at)}</small>
      <details data-detail="ldaps-${row.host.id}-${item?.b.id}-${source}"><summary>SHA-256 · ${hash.slice(0, 12)}…</summary>${ui.fingerprint(hash)}</details></div>`;
  }

  function served(row, item) {
    const { probe, check, issue } = item || {};
    const facts = check?.facts;
    const names = facts?.served?.present && digest(facts.served.fingerprint) === digest(facts.probe?.fingerprint) && facts.served_names;
    const saved = facts?.probe?.outcome === 'certificate' && leaf(row, item, facts.probe.fingerprint,
      names?.friendly_name || names?.common_name || names?.dns_names?.[0], 'Setup check', check.observedAt);
    const local = row.local && leaf(row, item, row.local, '', 'Local inspection', row.at);
    const live = !issue && probe && leaf(row, item, probe.servedFingerprint,
      probe.servedNames?.commonName || probe.servedNames?.dnsNames?.[0], 'Server check', probe.checkedAt);
    return html`${live || (!saved && !local && 'No leaf observed on port 636')}
      ${issue && html`<small>${issue}</small>`}
      ${live && html`<small>${item.stale && 'Out of date · '}Chain · ${probe.chainResult || 'unknown'} · TLS name ${probe.nameMatch == null ? 'not checked' : probe.nameMatch ? 'matches' : 'mismatch'}</small>`}
      ${saved}${(!live && !saved || Date.parse(row.at) > Date.parse(probe?.checkedAt || check?.observedAt)) && local}
      ${facts?.probe?.outcome === 'closed_without_certificate' && html`<small>No certificate at setup check · ${timestamp(check.observedAt)}</small>`}`;
  }

  function cells(row, item, group) {
    const { host: h, role, services, problem } = row;
    const hostLink = '#hosts/' + encodeURIComponent(h.id) + '?' + new URLSearchParams({ back: route(group), from: 'LDAPS overview' });
    const b = item?.b;
    const d = model.bindingDelivery(b);
    const coverage = { read: 'Read', absent: 'Absent', partial: 'Partial', unavailable: 'Unavailable', truncated: 'Truncated', unsupported: 'Unsupported' };
    const next = item ? linkButton(item.label, item.href || hostLink)
      : problem || !V.firstSetup.canCheck() ? linkButton('Review computer', hostLink)
      : services.length ? services.map(c => linkButton(services.length === 1 ? 'Add LDAPS binding' : `Bind on ${c.name}`,
        `#consumers/${encodeURIComponent(c.id)}/bind?kind=ldaps&place=ldaps`))
      : linkButton('Add a system', V.secure.href(h.connection_profile_id, { place: 'ldaps' }));
    const selected = row.selection && leaf(row, item, row.selection, '', 'Agent read-back', row.selectedAt);
    return [
      html`<a class="break" href="${hostLink}"><strong>${h.hostname}</strong></a>${h.display_name && html`<small class="break">${h.display_name}</small>`}
        <small>${h.environment} · ${role || 'LDAPS role reported'}</small>
        ${selected && html`<details data-detail="selection-${h.id}-${b?.id}"><summary>Last binding read</summary>${selected}</details>`}
        <small>Inspection · ${coverage[row.coverage] || 'Not reported'}${row.at && html` · ${timestamp(row.at)}${row.stale && ' · Out of date'}`}</small>`,
      served(row, item),
      b ? html`<a class="break" href="${item.binding}">${b.certificateName}</a>${b.versions?.length > 0 && ` · Version ${b.versions[0].number}`}
        <small class="break">${item.name} · ${b.params?.dc_fqdn || 'Missing DNS name'}</small>
        ${d && V.firstSetup.waitingCause(d.failure?.code) && html`<small>Waiting for version ${d.versionNumber}</small>`}
        ${item.paused && html`<small>Scheduling paused</small>`}` : problem ? 'Unconfirmed' : 'No LDAPS binding',
      html`${row.items?.length > 1 && html`<strong>${groups[item.group]}</strong>`}
        <div class="break">${item ? item.note : problem || (V.firstSetup.canCheck() ? 'Choose a certificate with the exact host name.' : 'An administrator can add a binding.')}</div>
        <div class="actions">${next}</div>`,
    ];
  }

  let loading;
  V.views.ldaps = {
    section: 'hosts', parent: ['systems?show=agents', 'Agents'], title: 'LDAPS overview',
    holdRefresh: () => loading === V.current.token,
    async load() {
      if (!canRead()) return null;
      const token = loading = V.current.token;
      try { return await load(token); }
      finally { if (loading === token) loading = undefined; }
    },
    render(data, { group } = {}) {
      if (!data || !canRead()) return ui.empty('LDAPS overview unavailable', 'Open Agents to see your available computers.', linkButton('Open Agents', '#systems?show=agents'));
      const { rows, jobsMissing } = data;
      const selected = groupOf(group);
      const counts = Object.keys(groups).map(key => [key, rows.filter(r => r.group === key)]);
      const total = rows.filter(r => r.group !== 'unknown').length;
      const complete = rows.filter(r => r.group === 'done').length;
      return html`<div id="ldaps-overview">
        ${title('LDAPS overview', 'Saved observations for Windows computers with the agent. Only this server’s live check verifies port 636. Opening the overview contacts no computer.',
          ui.button('Refresh overview', { action: 'reload-view' }))}
        ${jobsMissing && html`<p class="notice" role="status">Could not load recent jobs. Refresh before continuing setup.</p>`}
        ${!V.firstSetup.canCheck() && html`<p class="hint">A global administrator can review setup checks and configure delivery.</p>`}
        ${rows.length ? html`<p role="status"><strong>${complete} of ${total} LDAPS computers verified and trusted</strong> · Last 24 hours · All visible places per computer</p>
          <nav class="section-tabs" aria-label="Filter LDAPS computers">
            <a href="${path}" ${!selected && html`aria-current="page"`}>All (${rows.length})</a>
            ${counts.filter(([key, list]) => list.length || key === selected).map(([key, list]) =>
              html`<a href="${route(key)}" ${selected === key && html`aria-current="page"`}>${groups[key]} (${list.length})</a>`)}
          </nav>
          ${counts.filter(([key, list]) => selected ? key === selected : list.length).map(([key, list]) =>
            panel(groups[key], list.length ? html`${key === 'unknown' && html`<p>These computers lack LDAPS evidence and are excluded from progress.</p>`}
              ${table(['Computer', 'Observed on port 636', 'Intended certificate', 'Next step'],
                list.flatMap(row => (row.items || [null]).map(item => cells(row, item, selected))), groups[key])}`
              : ui.empty('No computers in this group', 'Choose another group or view all computers.', linkButton('Show all', path)), { count: list.length }))}`
          : ui.empty('No LDAPS computers to show', 'Open an enrolled Windows computer and review its last inspection.', linkButton('Open Agents', '#systems?show=agents'))}
      </div>`;
    },
  };
})();
