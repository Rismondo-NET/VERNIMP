// Read-only impact review. All deadlines use the server's snapshot time.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, title, panel, table, facts, when, day, fingerprint, linkButton, may } = V.ui;
  const caHref = (id) => '#settings/ca/vernimp/' + encodeURIComponent(id);
  const headings = ['Resolve before switching', 'Collect evidence', 'Schedule the change', 'Review historical use'];
  const issues = {
    no_delivery: 'No delivery plan for this binding', superseded: 'Delivery superseded',
    rollback: 'Review the rollback check', failed: 'Latest check failed', no_endpoint: 'No live endpoint',
    not_checked: 'Not checked, blocked by the scan allowlist',
  };
  const valid = (at) => Number.isFinite(Date.parse(at));
  const time = (at) => valid(at) ? when(at) : 'Unknown';
  const key = (fp) => /^[0-9a-f]{64}$/i.test(fp) ? fp.toLowerCase() : '';
  const identity = (label, fp) => html`<details><summary>${label}</summary>${fingerprint(key(fp), 'Fingerprint unknown')}</details>`;
  const link = (href, label) => html`<a class="break" href="${href}">${label}</a>`;

  function review(plan) {
    const now = Date.parse(plan.asOf);
    const groups = headings.map(() => []);
    const generation = new Map(plan.generations.map((g) => [g.id, g]));
    const certificates = new Map(plan.certificates.map((c) => [c.id, c]));
    const byLeaf = new Map();
    const served = new Set(plan.services.map((s) => s.certificateId));
    const add = (level, at, object, reason, evidence, next) => {
      groups[level].push({ at: valid(at) ? Date.parse(at) : Infinity, cells: [object,
        html`<strong>${reason}</strong>${at && html`<small>Expires ${time(at)}</small>`}`, evidence, next] });
    };
    const lifespan = (v) => {
      if (!valid(v?.notAfter) || !valid(v.notBefore)) return 'Validity unknown';
      if (Date.parse(v.notBefore) > now) return 'Not yet valid';
      if (Date.parse(v.notAfter) <= now) return 'Expired';
      if (Date.parse(v.notAfter) <= now + 30 * day) return 'Expires within 30 days';
      return '';
    };
    const genLabel = (g) => g.name + ' · generation ' + g.generation;
    const chainEnd = (g) => g?.chain.reduce((first, ca) =>
      !first || Date.parse(ca.notAfter) < Date.parse(first.notAfter) ? ca : first, null);
    const pathProblem = (g) => g?.incomplete || !g?.chain.length ? 'CA chain incomplete'
      : g.chain.map(lifespan).find(Boolean) || '';
    for (const g of plan.generations) {
      const current = g.active;
      const end = chainEnd(g);
      const retired = !current && valid(g.serveUntil) && Date.parse(g.serveUntil) <= now;
      const problem = pathProblem(g) || (!retired && !(Date.parse(g.crlNextUpdate) > now) ? 'Check the revocation list' : '');
      const action = current && may('manage') && problem !== 'Check the revocation list' ? link(caHref(g.profileId) + '/renew', 'Review CA renewal')
        : link(caHref(g.profileId), 'Review CA publications');
      add(retired ? 3 : problem ? 0 : 2, end?.notAfter,
        html`<strong class="break">${genLabel(g)}</strong><small>${g.kind === 'root' ? 'Root' : 'Subordinate'} · ${current ? 'Active' : 'Previous'}</small>`,
        problem || (current ? 'Plan the signing change' : retired ? 'Publication period ended' : 'Keep publications available'),
        html`${end && html`<span class="break">Earliest expiry · ${end.subject}</span>`}
          <small>CRL next update ${time(g.crlNextUpdate)}</small>
          ${g.serveUntil && html`<small>Publication ends ${time(g.serveUntil)}</small>`}
          <details><summary>Inspect CA chain (${g.chain.length})</summary>
            ${may('manage') && html`<small class="break">CA profile ID · ${g.profileId}</small>`}
            ${g.chain.map((ca) => html`<p class="break">${ca.subject}<small>${time(ca.notBefore)} – ${time(ca.notAfter)}</small>${fingerprint(ca.fingerprint)}</p>`)}
          </details>`, action);
    }

    for (const c of plan.certificates) {
      const href = '#certificates/' + encodeURIComponent(c.id);
      const object = html`<strong class="break">${c.name}</strong><small>${c.archived ? 'Archived' : c.paused ? 'Paused' : 'Certificate'}</small>`;
      const next = link(href, 'Review certificate');
      if (!c.versions.length) add(1, null, object, 'No issued version', 'Configured CA profile only', next);
      for (const [i, v] of c.versions.entries()) {
        const g = generation.get(v.generationId);
        if (g && key(v.fingerprint)) {
          const fp = key(v.fingerprint);
          if (!byLeaf.has(fp)) byLeaf.set(fp, []);
          byLeaf.get(fp).push({ c, v, g });
        }
        if (i && !g) continue;
        const problem = v.revoked ? 'Revoked' : lifespan(v) || (g && pathProblem(g) ? 'Review CA chain validity' : '');
        const gap = !g ? 'No matching signing generation' : !key(v.fingerprint) ? 'Fingerprint missing'
          : !served.has(c.id) && !i ? 'Service use unknown' : '';
        const historical = c.archived || (i && (v.revoked || Date.parse(v.notAfter) <= now));
        const level = historical ? 3 : problem ? 0 : gap ? 1 : 2;
        add(level, v.notAfter, html`${object}<small>Version ${v.number} · ${i ? 'Previous' : 'Latest'}</small>`,
          problem || gap || (!g.active ? 'Previous signing generation' : i ? 'Check remaining copies' : 'Plan replacement'),
          html`<span class="break">${g ? genLabel(g) : 'Issuance by this CA is unconfirmed'}</span>
            <small>Valid from ${time(v.notBefore)}</small>${problem && gap && html`<small>${gap}</small>`}
            ${identity('Leaf SHA-256', v.fingerprint)}`, next);
      }
    }

    for (const s of plan.services) {
      const monitor = !!s.monitorId;
      const target = monitor ? '#discovery/monitored-endpoints/' + encodeURIComponent(s.monitorId)
        : '#consumers/' + encodeURIComponent(s.consumerId) + '?binding=' + encodeURIComponent(s.bindingId);
      const cert = certificates.get(s.certificateId);
      const match = (fp) => {
        const hits = (byLeaf.get(key(fp)) || []).filter((hit) => !cert || hit.c.id === cert.id);
        return hits.length === 1 ? hits[0] : null;
      };
      const intended = cert?.versions.find((v) => v.id === s.intendedVersionId);
      const checked = Date.parse(s.checkedAt);
      const read = Date.parse(s.configuredAt);
      const limit = monitor ? 2 * s.intervalSeconds * 1000 : day;
      const problem = issues[s.problem] || (s.paused ? 'Service paused' :
        !valid(s.checkedAt) || checked > now ? 'Check time missing or in the future' :
        s.chainResult === 'unreachable' ? 'Latest check failed' :
        !key(s.fingerprint) ? 'No usable live fingerprint' :
        !monitor && (!valid(s.configuredAt) || read > now) ? 'Read-back time unknown' :
        !monitor && checked < read ? 'Check predates read-back' :
        !(limit > 0) || now - checked > limit ? 'Check is stale' : '');
      const hit = !problem && match(s.fingerprint);
      const configured = !monitor && match(s.configuredFingerprint);
      const expiry = !problem && (s.notAfter || hit?.v.notAfter);
      const risk = !problem && (!hit ? 'Live leaf differs or is unknown'
        : hit.v.revoked ? 'Revoked leaf observed' : lifespan(hit.v) || pathProblem(hit.g) ||
        (valid(s.notAfter) && Date.parse(s.notAfter) <= now ? 'Observed leaf expired'
          : !monitor && (!configured || configured.v.id !== hit.v.id) ? 'Check certificate selection'
          : intended && intended.id !== hit.v.id ? 'Live leaf differs from delivery plan'
          : s.nameMatch === false ? 'TLS name mismatch'
          : s.chainResult && s.chainResult !== 'trusted' ? 'Review server chain result'
          : hit.v !== hit.c.versions[0] || !hit.g.active ? 'Older version observed' : ''));
      const gap = problem || (!monitor && now - read > day ? 'Read-back is stale'
        : !monitor && !intended ? 'Delivery version unknown'
        : !s.chainResult || s.nameMatch == null ? 'Chain or name check missing' : '');
      const evidence = html`${cert && html`<span class="break">Linked to ${cert.name}</span>`}
        ${intended && html`<small>Delivery plan · Version ${intended.number}</small>`}
        ${!monitor && html`<small>Read-back · ${configured ? 'Version ' + configured.v.number : s.configuredFingerprint === '' ? 'Nothing selected' : 'Unknown'} · ${time(s.configuredAt)}</small>`}
        <small>Last check · ${time(s.checkedAt)}</small>
        ${hit && html`<span class="break">${hit.c.name} · version ${hit.v.number}<small>${genLabel(hit.g)}</small></span>`}
        ${!problem && html`<small>Server chain · ${s.chainResult || 'Unknown'} · TLS name ${s.nameMatch == null ? 'unknown' : s.nameMatch ? 'matches' : 'differs'}</small>`}
        ${problem && s.notAfter && html`<small>Last observed expiry · ${time(s.notAfter)}</small>`}
        ${key(s.configuredFingerprint) && !configured && identity('Read-back SHA-256', s.configuredFingerprint)}
        ${key(s.fingerprint) && identity('Last observed SHA-256', s.fingerprint)}`;
      add(risk ? 0 : gap ? 1 : 2, expiry,
        html`<strong class="break">${s.name}</strong><small class="break">${monitor ? 'Monitor' : 'Binding'}${s.host && ' · ' + s.host + ':' + s.port}</small>
          ${s.sni && html`<small class="break">SNI ${s.sni}</small>`}`,
        risk || gap || 'Test the replacement with clients', evidence, link(target, monitor ? 'Review endpoint' : 'Review binding'));
    }
    return groups.map((rows) => rows.sort((a, b) => a.at - b.at).map((r) => r.cells));
  }

  // Only the displayed snapshot. Keep service, leaf and subject information out
  // of the download. The PEM inventory stays outside the console entirely.
  function downloadPlan(plan) {
    const tooLarge = () => V.ui.toast('This plan exceeds the offline comparison limits. Review the CA chains individually.', { tone: 'error' });
    if (plan.generations.length > 1024 || plan.generations.some((g) => g.chain.length > 32)) return tooLarge();
    const generations = plan.generations.map(({ profileId, generation, kind, active, incomplete, chain }) => ({
      profileId, generation, kind, active, incomplete,
      chain: chain.map(({ fingerprint, notBefore, notAfter }) => ({ fingerprint, notBefore, notAfter })),
    }));
    const snapshot = { id: plan.id, asOf: plan.asOf, incomplete: plan.incomplete, generations };
    const file = new Blob([JSON.stringify(snapshot)], { type: 'application/json' });
    if (file.size > 1024 * 1024) return tooLarge();
    const link = document.createElement('a');
    link.download = 'ca-plan.json';
    link.href = URL.createObjectURL(file);
    try { link.click(); } finally { setTimeout(() => URL.revokeObjectURL(link.href), 1000); }
  }

  V.views['issuing-ca-change-plan'] = {
    section: 'settings', parent: ['settings/ca', 'Certificate authorities'], title: 'Plan CA change',
    // Keep an explicit snapshot while operators compare generations and fingerprints.
    holdRefresh: () => true,
    async load({ id }) {
      if (!may('read') || V.api.isSample()) return null;
      const plan = await V.api.call('caChangePlan', { params: { id } });
      if (plan.id !== id || !valid(plan.asOf)) throw new Error('Reload the CA to review its change plan.');
      return plan;
    },
    render(plan) {
      if (!plan) return title('Plan CA change', 'Open a managed CA with installation-wide read access on a live console.');
      const groups = review(plan);
      return html`<div class="ca-change">
        ${title('Plan CA change', plan.name + ' · ' + plan.environment, html`${linkButton('Back to CA', caHref(plan.id))}<button type="button" data-action="reload-view">Refresh plan</button>`)}
        ${facts([['Resolve first', groups[0].length], ['Evidence gaps', groups[1].length],
          ['Certificates', plan.certificates.length], ['Service checks', plan.services.length]])}
        <p><strong>Client trust is unknown.</strong> Test the new chain in each client group before switching. Keep the old CA and revocation lists available while certificates still depend on them.</p>
        ${may('manage') && !V.api.isSample() && plan.generations.length > 0 && html`<details data-detail="client-ca-inventory">
          <summary>Compare client CA certificates offline</summary>
          <p>Download the profile IDs, generations, validity dates and SHA-256 fingerprints from this plan. Save the client group’s public CA certificates locally as <code>client-cas.pem</code>. Exclude private keys.</p>
          <button type="button" id="download-ca-plan">Download CA plan</button>
          <p>In the folder with both files, run <code class="break">vernimpd compare-trust ca-plan.json client-cas.pem</code>. This checks which roots appear in the file. It leaves client settings unchanged.</p>
        </details>`}
        <p>Stored evidence at ${time(plan.asOf)}. This review starts no checks or changes. ${!may('manage') && 'Ask an administrator to review CA renewal.'}</p>
        ${plan.incomplete && html`<p class="notice">A stored CA chain is incomplete. Some dependencies may be missing. Review CA publications before proceeding.</p>`}
        ${!plan.generations.length && html`<p class="notice">No signing generation recorded. Review activation on the CA page.</p>`}
        ${!plan.services.length && html`<p>No linked services found in this inventory. Check external installations separately.</p>`}
        ${groups.map((rows, i) => rows.length > 0 && panel(headings[i],
          table(['CA, certificate or service', 'Reason', 'Evidence', 'Next step'], rows, headings[i]), { count: rows.length }))}
        <p class="muted">Expiry review covers 30 days. Recheck bindings after 24 hours and monitors after two probe intervals. A service may have separate binding and monitoring checks. ${!may('manage') && 'Archived certificates are excluded.'}</p>
      </div>`;
    },
    bind(root, plan) {
      root.querySelector('#download-ca-plan')?.addEventListener('click', () => {
        if (!may('manage') || V.api.isSample() || !plan?.generations.length) return;
        try { downloadPlan(plan); } catch {
          V.ui.toast('Could not download the CA plan. Refresh the plan and try again.', { tone: 'error' });
        }
      });
    },
  };
})();
