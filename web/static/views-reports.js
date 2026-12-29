(() => {
  'use strict';
  const V = window.Vernimp;
  const { html, put, title, panel, empty, clock, day, date, when, table, fit, $, chip, may, CERTIFICATE_STATES,
    certificateStatus, pausedNearExpiry } = V.ui;
  const { certificateLink, count, bindingTotal, bindingStatus, approvalNeeded } = V.certificateSummary;

  const shortDate = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short' });
  const calendarDay = (t) => {
    const d = new Date(t);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  };
  const fromDay = (value) => Date.parse(value + 'T00:00:00Z');

  function monday(t) {
    const d = new Date(t);
    d.setHours(0, 0, 0, 0);
    d.setDate(d.getDate() - (d.getDay() + 6) % 7);
    return d;
  }

  function scheduledWeeks(certificates, from, until) {
    const events = certificates.flatMap((c) => [
      { c, kind: 'expiry', at: c.notAfter, label: 'Expiry' },
      ...(!c.source && !c.paused && !['paused', 'expired', 'client_renewed'].includes(c.state) ? [{ c, kind: 'renewal', at: c.renewalStartsAt,
        label: c.renewalSource === 'manual' ? 'CSR preparation' : 'Renewal starts' }] : []),
    ]).filter((event) => {
      const ms = Date.parse(event.at);
      return ms >= from && ms < until;
    }).sort((a, b) => Date.parse(a.at) - Date.parse(b.at) || a.c.name.localeCompare(b.c.name));
    const byWeek = new Map();
    for (const event of events) {
      const key = calendarDay(monday(event.at));
      if (!byWeek.has(key)) byWeek.set(key, []);
      byWeek.get(key).push(event);
    }
    const weeks = [];
    // Step across local calendar weeks so a DST change cannot move an event to the wrong week.
    for (const start = monday(from); start < until; start.setDate(start.getDate() + 7)) {
      const entries = byWeek.get(calendarDay(start)) || [];
      const renewals = entries.filter((event) => event.kind === 'renewal').length;
      weeks.push({ start: new Date(start), entries, renewals, expiries: entries.length - renewals });
    }
    return weeks;
  }

  function categories(certificates, field, fallback) {
    const counts = new Map();
    for (const c of certificates) {
      const name = c[field] || fallback;
      counts.set(name, (counts.get(name) || 0) + 1);
    }
    return [...counts].sort(([name, n], [other, m]) => m - n || name.localeCompare(other));
  }

  const categoryTones = ['authority-1', 'authority-2', 'authority-3'];
  const namedSeries = (rows) => rows.map(([label, value], i) => [label, value, categoryTones[i]]);
  const legend = (series) => html`<dl class="report-legend">
    ${series.map(([label, value, tone]) => html`<div>
      <dt><span class="report-swatch is-${tone}" aria-hidden="true"></span>${label}</dt>
      <dd>${value.toLocaleString()}</dd>
    </div>`)}
  </dl>`;

  function donut(id, heading, unit, series) {
    const total = series.reduce((sum, [, value]) => sum + value, 0);
    const segments = series.filter(([, value]) => value > 0);
    let offset = 0;
    return html`<section class="panel report-chart" aria-labelledby="${id}">
      <h2 id="${id}">${heading}</h2>
      ${total ? html`<div class="report-donut-body">
        <div class="report-donut" aria-hidden="true">
          <svg viewBox="0 0 112 112" focusable="false">
            <circle class="report-donut-track" cx="56" cy="56" r="44"></circle>
            ${segments.map(([, value, tone]) => {
              const length = 100 * value / total;
              const gap = segments.length > 1 ? Math.min(length / 2, 200 / (2 * Math.PI * 44)) : 0;
              const start = offset + gap / 2;
              offset += length;
              return html`<circle class="report-donut-mark is-${tone}" cx="56" cy="56" r="44" pathLength="100"
                stroke-dasharray="${length - gap} ${100 - length + gap}" stroke-dashoffset="${-start}" transform="rotate(-90 56 56)"></circle>`;
            })}
          </svg>
          <div class="report-donut-total"><strong>${total.toLocaleString()}</strong></div>
        </div>
        <span class="visually-hidden">${count(total, unit)} total</span>${legend(series)}
      </div>` : html`<p class="muted report-chart-empty">No ${unit}s configured.</p>`}
    </section>`;
  }

  function authorityChart(certificates) {
    const rows = categories(certificates, 'caProfile', 'Authority unavailable');
    if (rows.length <= categoryTones.length) return donut('report-ca', 'By certificate authority', 'certificate', namedSeries(rows));
    const max = rows[0][1];
    return html`<section class="panel report-chart" aria-labelledby="report-ca">
      <h2 id="report-ca">By certificate authority</h2>
      <p class="muted">${count(certificates.length, 'certificate')}</p>
      <dl class="report-ranked">
        ${rows.map(([name, value]) => html`<div><dt>${name}</dt><dd>${value.toLocaleString()}</dd>
          <svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true" focusable="false">
            <rect class="report-bar-track" width="100" height="6"></rect>
            <rect class="report-bar is-authority-1" width="${100 * value / max}" height="6"></rect>
          </svg></div>`)}
      </dl>
    </section>`;
  }

  function inventoryCharts(certificates, bindings) {
    if (!certificates.length) return '';
    const statusCounts = new Map();
    for (const c of certificates) statusCounts.set(V.ui.shownState(c), (statusCounts.get(V.ui.shownState(c)) || 0) + 1);
    const due = statusCounts.get('renewal_due') || 0;
    const manual = certificates.filter((c) => V.ui.shownState(c) === 'renewal_due' && c.renewalSource === 'manual').length;
    const dueLabel = manual === 0 ? 'Renewal due' : manual === due ? 'Upload due' : 'Renewal or upload due';
    return html`<div class="report-chart-grid">
      ${donut('report-status', 'Certificate status', 'certificate', Object.entries(CERTIFICATE_STATES).map(([key, [tone, label]]) =>
        [key === 'renewal_due' ? dueLabel : label, statusCounts.get(key) || 0, key === 'paused' ? 'paused' : tone]))}
      ${authorityChart(certificates)}
      ${donut('report-bindings', 'Place verification', 'place', [
        ['Verified live', bindings.verified, 'success'],
        ['Without live check (read back only)', bindings.unprobed, 'info'],
        ['Failed', bindings.failed, 'error'],
        ['In progress', bindings.inProgress, 'automation'],
        ['Not verified', bindings.notVerified, 'neutral'],
      ])}
    </div>`;
  }

  function timeline(weeks, from, until) {
    const width = 840;
    const plotHeight = 112;
    const column = width / weeks.length;
    const barWidth = column * 0.24;
    const max = Math.max(...weeks.flatMap((w) => [w.expiries, w.renewals]));
    const step = Math.max(1, Math.ceil(max / 4));
    const bound = Math.ceil(max / step) * step;
    const ticks = Array.from({ length: bound / step + 1 }, (_, i) => bound - i * step);
    const y = (value) => plotHeight * (1 - value / bound);
    const hasManual = weeks.some((w) => w.entries.some((e) => e.kind === 'renewal' && e.c.renewalSource === 'manual'));
    const renewalLabel = hasManual ? 'Renewal starts and CSR preparations' : 'Renewal starts';
    const labels = [['Expiries', weeks.reduce((n, w) => n + w.expiries, 0), 'expiry'],
      [renewalLabel, weeks.reduce((n, w) => n + w.renewals, 0), 'renewal']];
    const weeklyTotal = (expiries, renewals) => `${count(expiries, 'expiry', 'expiries')} and ${renewals} ${hasManual
      ? 'renewal or CSR events' : renewals === 1 ? 'renewal start' : 'renewal starts'}`;
    return panel('Certificate events by week', html`<p class="muted report-timeline-period">${weeklyTotal(labels[0][1], labels[1][1])} from ${date(from)} to ${date(until)}.</p>
      <div class="report-timeline-legend">${legend(labels)}</div>
      <div class="report-timeline-chart" aria-hidden="true">
        <div class="report-timeline-axis">${ticks.map((tick) => html`<span>${tick}</span>`)}</div>
        <svg viewBox="0 0 ${width} ${plotHeight}" preserveAspectRatio="none" focusable="false">
          ${ticks.map((tick) => html`<line class="report-gridline" x1="0" x2="${width}" y1="${y(tick)}" y2="${y(tick)}"></line>`)}
          ${weeks.map(({ start, expiries, renewals }, i) => {
            const center = (i + 0.5) * column;
            const expiryX = renewals ? center - barWidth - 2 : center - barWidth / 2;
            const renewalX = expiries ? center + 2 : center - barWidth / 2;
            return html`<g><title>Week of ${date(start)}: ${weeklyTotal(expiries, renewals)}</title>
              <rect x="${i * column}" y="0" width="${column}" height="${plotHeight}" fill="transparent"></rect>
              ${expiries > 0 && html`<rect class="report-bar is-expiry" x="${expiryX}" y="${y(expiries)}" width="${barWidth}" height="${plotHeight - y(expiries)}"></rect>`}
              ${renewals > 0 && html`<rect class="report-bar is-renewal" x="${renewalX}" y="${y(renewals)}" width="${barWidth}" height="${plotHeight - y(renewals)}"></rect>`}
            </g>`;
          })}
        </svg>
        <div class="report-timeline-labels">${weeks.map((w) => html`<span>${shortDate.format(w.start)}</span>`)}</div>
      </div>
      <details class="report-data" data-detail="report-counts"><summary>Show weekly counts</summary>
        ${table(['Week of', 'Expiries', renewalLabel], weeks.map((w) => [date(w.start), w.expiries, w.renewals]), 'Certificate events by local week')}
      </details>`, { id: 'report-timeline' });
  }

  // The charts, the agenda and the lists of this page would be only devices once there are thousands of them.
  function devicePanel(counts) {
    if (!counts?.devices) return '';
    const protocol = { scep: 'SCEP', est: 'EST' };
    const link = (p, n, label, fields = {}) => !n ? '0' : !p.profile ? n.toLocaleString() : html`<a href="#certificates?${new URLSearchParams({ list: 'devices', profile: p.profile.id, ...fields })}"
      aria-label="${n.toLocaleString()} ${label} of ${p.profile.name}">${n.toLocaleString()}</a>`;
    return panel('Clients and devices', html`<p class="muted report-description">Issued through SCEP and EST, and in none of the other numbers on this page.
      A device renews its own certificate. VERNIMP does not see whether it has installed it.</p>
      ${table(['Profile', 'Certificates', 'In order', 'End soon', 'Ended', 'Wait for somebody', 'Revoked', 'Renewed in 7 days'], counts.deviceProfiles.map((p) => [
        p.profile ? html`<strong>${p.profile.name}</strong><small>${protocol[p.protocol]}</small>` : html`<strong>${protocol[p.protocol]}</strong>`,
        link(p, p.devices, 'certificates'), link(p, p.states.in_order, 'in order', { state: 'in_order' }), link(p, p.states.ending, 'end soon', { state: 'ending' }),
        link(p, p.states.ended, 'ended', { state: 'ended' }), link(p, p.states.waiting, 'wait for somebody', { state: 'waiting' }), link(p, p.states.revoked, 'revoked', { state: 'revoked' }),
        p.renewed.toLocaleString(),
      ]), 'Certificates of clients and devices by profile')}`, { id: 'report-devices', count: counts.devices.toLocaleString(), actions: V.ui.linkButton('Open list', '#certificates?list=devices') });
  }

  const alertRank = { info: 0, warning: 1, error: 2 };
  const strongerAlert = (current, candidate) =>
    candidate && (!current || alertRank[candidate.severity] > alertRank[current.severity]) ? candidate : current;
  const approvalLabel = (c, a) => (c.approvalGap || a?.cause?.evidence?.action) === 'deliver'
    ? 'Delivery lacks approval' : 'Renewal lacks approval';
  const agendaAlertLabels = {
    clock_offset: 'CA clock offset',
    clock_skew: 'Server clock and CA disagree',
    manual_csr_ready: 'CSR ready',
  };
  // Delivery alerts on consumers identify the certificate in the condition suffix.
  const deliveryAlertConditions = new Set(['deploy_failed', 'not_serving', 'chain_problem', 'name_mismatch']);
  function alertCertificate(a) {
    if (a.certificateId) return a.certificateId;
    if (a.objectType === 'certificate') return a.objectId;
    if (a.objectType !== 'consumer') return '';
    const [condition, certificate] = a.condition.split(':', 2);
    return deliveryAlertConditions.has(condition) ? certificate : '';
  }

  function alertLookup(alerts) {
    const openAlerts = new Map();
    for (const a of alerts || []) {
      if (a.state !== 'open' || (a.severity === 'info' && a.condition !== 'manual_csr_ready')) continue;
      const certificate = alertCertificate(a);
      const key = certificate || (a.objectType === 'ca_profile' ? `${a.objectId}/${a.condition}` : '');
      if (key) openAlerts.set(key, strongerAlert(openAlerts.get(key), a));
    }
    return (c) => {
      const profileAlert = openAlerts.get(`${c.caProfileId}/${c.renewalProblem}`);
      const alert = strongerAlert(openAlerts.get(c.id), profileAlert);
      if (!alert) return '';
      const label = alert.condition === 'approval_due' ? approvalLabel(c, alert)
        : agendaAlertLabels[alert.condition] || alert.title || 'Open alert';
      return html`<small><a class="report-status-note" href="#alerts?alert=${encodeURIComponent(alert.id)}"
        aria-label="${label}. Open alert for ${c.name}">${label}</a></small>`;
    };
  }

  function agenda(weeks, alertFor, from, hasCertificates) {
    const events = weeks.flatMap((week) => week.entries);
    const more = events.slice(8);
    const note = ({ c, kind }) => {
      const alert = alertFor(c);
      if (alert) return alert;
      if (kind === 'expiry' && pausedNearExpiry(c, from)) return html`<small class="report-status-note">Expiry within 30 days</small>`;
      if (kind === 'renewal' && approvalNeeded(c)) return html`<small class="report-status-note">${approvalLabel(c)}</small>`;
      return '';
    };
    const eventTable = (list, caption) => table([fit('Date'), 'Certificate', fit('Event'), 'Status'], list.map((event) => [
      when(event.at, { utc: true }),
      html`<a href="${certificateLink(event.c.id)}">${event.c.name}</a>`,
      html`<span class="report-event-kind is-${event.kind}"><span aria-hidden="true"></span>${event.label}</span>`,
      html`${certificateStatus(event.c)}${note(event)}`,
    ]), caption);
    return panel('90-day agenda', events.length ? html`<p class="muted report-agenda-note">Inventory dates in local time and UTC. Status reflects the latest version.</p>
      <div class="report-agenda">${eventTable(events.slice(0, 8), 'Certificate events in the next 90 days, earliest first')}
        ${more.length > 0 && html`<details class="report-data report-more-events" data-detail="report-more-events">
          <summary>Show ${count(more.length, 'more event')}</summary>
          ${eventTable(more, 'Later certificate events')}
        </details>`}</div>`
      : html`<p class="muted">No certificate events in the next 90 days.</p>
        ${hasCertificates && html`<a href="#certificates">Open certificates</a>`}`, { id: 'report-agenda' });
  }

  const validTime = (at) => Number.isFinite(Date.parse(at));
  const expiryDate = (expiry) => {
    const time = Date.parse(expiry);
    return { expiry, expires: Number.isFinite(time) ? time : Infinity };
  };
  const byExpiry = (a, b) => a.expires - b.expires || a.name.localeCompare(b.name);
  const needsApproval = (c) => !c.source && approvalNeeded(c);
  const certificateName = (c) => html`<a href="${certificateLink(c.id)}"><strong>${c.name}</strong></a>
    <small>${V.ui.ENVIRONMENTS[c.environment] || c.environment} · ${c.caProfile || 'Authority unavailable'}</small>`;

  // Deployments are newest first. A newer plan for a different binding of the same
  // consumer must not mask this one. Removed pairings survive in delivery history.
  function deliveryProbes(deployments, inventory) {
    const remaining = new Map();
    for (const c of inventory.values()) {
      if (!c.totalBindings) continue;
      const ids = new Set(c.bindingIds);
      if (ids.size !== c.totalBindings) return null;
      remaining.set(c.id, ids);
    }
    const rows = [];
    for (const d of deployments) {
      const c = inventory.get(d.certificateId);
      const ids = remaining.get(d.certificateId);
      if (!ids?.size || d.mode === 'import') continue;
      const places = new Map();
      for (const p of d.bindings) {
        if (!ids.delete(p.bindingId)) continue;
        if (!d.supersededBy && d.state !== 'superseded' && !p.supersededBy && p.verifiable) places.set(p.bindingId, p);
      }
      for (const e of d.endpoints) {
        const p = places.get(e.bindingId);
        if (!p) continue;
        // A subsequent deploy check can replace an older rollback observation.
        // A timestamp tie can't establish order from this response.
        const rollback = d.rollbackEndpoints?.some((r) => r.bindingId === e.bindingId && r.host === e.host &&
          r.port === e.port && r.sni === e.sni && Date.parse(r.checkedAt) >= Date.parse(e.checkedAt));
        const unavailable = d.retired || d.consumerRemoved ? 'Historical delivery'
          : d.state === 'rolling_back' || d.state === 'rolled_back' || p.state === 'restoring' || p.state === 'restored' || rollback
          ? 'Rollback · review delivery'
          : !validTime(e.checkedAt) ? 'Awaiting probe'
          : !V.model.afterReadBack(e) ? 'Check predates read-back'
          : e.error || !e.servedFingerprint ? 'No usable probe result' : '';
        const conflict = e.fingerprintMatch === true && d.versionFingerprint && e.servedFingerprint !== d.versionFingerprint;
        rows.push({ name: e.host, c, e, unavailable, conflict, ...expiryDate(unavailable ? null : e.servedNotAfter),
          deliveryId: d.id, consumer: d.consumerName, version: d.versionNumber });
      }
    }
    return rows.sort(byExpiry);
  }

  function monitorRows(endpoints, inventory) {
    return endpoints.map((e) => {
      // lastExpiry survives failed probes. It is then historical evidence only.
      const status = e.paused ? 'Paused' : !e.lastStatus ? 'Awaiting first probe'
        : e.lastStatus === 'unreachable' ? 'Unreachable' : e.lastStatus === 'observed' ? 'Observed' : e.lastStatus === 'not_checked' ? 'Not checked' : 'Needs attention';
      return { name: e.name, c: inventory.get(e.certificateId), e, status,
        ...expiryDate(!e.paused && e.lastStatus === 'observed' ? e.lastExpiry : null) };
    }).sort(byExpiry);
  }

  const probeIssue = ({ e, unavailable, conflict }) => !unavailable && (conflict || e.fingerprintMatch === false || e.nameMatch === false ||
    (e.chainResult && e.chainResult !== 'trusted'));
  function expirySummary(rows, now, issues = 0) {
    const expired = rows.filter((r) => r.expires <= now).length;
    const soon = rows.filter((r) => r.expires > now && r.expires <= now + 30 * day).length;
    const unissued = rows.filter((r) => !r.e && r.expires === Infinity && r.c.state === 'not_issued').length;
    const revoked = rows.filter((r) => !r.e && r.c.state === 'revoked').length;
    const missing = rows.filter((r) => r.expires === Infinity).length - unissued;
    const notes = [
      expired && html`<span class="report-urgent">${expired} expired</span>`,
      revoked && html`<span class="report-urgent">${revoked} revoked</span>`,
      soon && `${soon} expiring within 30 days`,
      unissued && `${unissued} not issued`,
      missing && `${missing} unknown`,
      issues && html`<span class="report-caution">${issues} with TLS issues</span>`,
    ].filter(Boolean);
    return notes.length ? notes.map((note, i) => html`${i > 0 && ' · '}${note}`) : 'No expiries within 30 days';
  }

  function observedExpiry(expiry, now) {
    if (!validTime(expiry)) return 'Unknown';
    const left = Date.parse(expiry) - now;
    return html`${when(expiry)}${left <= 30 * day && html`<small>${left <= 0 ? chip('error', 'Expired') : chip('warning', 'Within 30 days')}</small>`}`;
  }

  const linkedExpiry = (c) => c ? html`<a href="${certificateLink(c.id)}">${c.name}</a>
    <small>${when(c.notAfter, { none: 'No expiry date' })}</small>` : 'No linked certificate';

  function probeCells({ c, e, unavailable, conflict, expiry, deliveryId, consumer, version }, now) {
    const [tone, trust] = V.pieces.CHAIN[e.chainResult] || ['neutral', 'Not checked'];
    return [
      html`<a href="#deployments/${encodeURIComponent(deliveryId)}"><strong>${e.host ? V.model.addressOf(e) : 'Open delivery'}</strong></a>
        ${e.sni && e.sni !== e.host && html`<small>TLS name ${e.sni}</small>`}
        <small>${consumer && `${consumer} · `}Version ${version}</small>`,
      html`${observedExpiry(expiry, now)}${!validTime(expiry) && html`<small>${unavailable || 'Expiry not recorded'}</small>`}
        ${validTime(e.checkedAt) && html`<small>Checked ${when(e.checkedAt)}</small>`}`,
      linkedExpiry(c),
      unavailable ? 'Not confirmed' : html`${conflict ? chip('warning', 'Conflicting evidence')
        : V.pieces.leafCheck(e, e.fingerprintMatch, `Matches v${version}`, `Differs from v${version}`)}
        ${version !== c.currentVersion && html`<small>Inventory is v${c.currentVersion}</small>`}`,
      unavailable ? 'Not confirmed' : html`${chip(tone, trust)}<small>${V.pieces.nameCheck(e)}</small>`,
    ];
  }

  function monitorCells({ name, c, e, status, expiry }, now) {
    return [
      html`<a href="#discovery/monitored-endpoints/${encodeURIComponent(e.id)}"><strong>${name}</strong></a>
        ${e.address && e.address !== name && html`<small>${e.address}</small>`}`,
      status,
      html`${observedExpiry(expiry, now)}
        ${!expiry && validTime(e.lastExpiry) && html`<small>Last known expiry ${when(e.lastExpiry)}</small>`}`,
      linkedExpiry(c),
    ];
  }

  function reviewGroups({ certificates, probes, monitors }, now, alertFor) {
    const inventory = certificates.map((c) => ({ name: c.name, ...expiryDate(c.notAfter), c })).sort(byExpiry);
    const held = c => !c.paused && c.renewalSource === 'held';
    const renewals = inventory.filter(({ c }) => held(c) || c.state === 'renewal_due' || needsApproval(c))
      .map((row) => ({ ...row, due: held(row.c) ? row.c.notAfter : needsApproval(row.c) ? row.c.approvalNeededBy : row.c.renewalStartsAt }))
      .sort((a, b) => Date.parse(a.due) - Date.parse(b.due) || byExpiry(a, b));
    const holds = renewals.filter(({ c }) => held(c)).length;
    const due = renewals.filter(({ c }) => !held(c) && c.state === 'renewal_due').length;
    const gaps = renewals.filter(({ c }) => needsApproval(c)).length;
    const overdue = renewals.filter(({ c, due }) => needsApproval(c) && Date.parse(due) <= now).length;
    const groups = [
      {
        id: 'inventory', label: 'Certificates', rows: inventory, heading: 'Inventory by expiry',
        note: inventory.length ? expirySummary(inventory, now) : 'No certificates in inventory',
        description: 'Latest versions, earliest expiry first. Verified live means the fingerprint matched. Trust and name checks are separate.',
        columns: ['Certificate', 'Inventory expiry', 'Status', 'Places'],
        cells: ({ c }) => [certificateName(c), html`${when(c.notAfter, { none: 'No expiry date' })}
          ${pausedNearExpiry(c, now) && html`<small>${chip('warning', 'Within 30 days')}</small>`}`,
          html`${certificateStatus(c)}${alertFor(c)}`, bindingStatus(c)],
        empty: empty('No certificates to report', may('manage') ? 'Add a certificate to track its status and place verification.'
          : 'Certificates will appear here when they are available to you.',
          may('manage') ? V.ui.linkButton('Add certificate', '#certificates/new') : html`<a href="#certificates">Open certificates</a>`),
      },
      {
        id: 'renewals', label: 'Renewal work', rows: renewals, heading: 'Renewals to review',
        note: html`${due} due${holds > 0 && ` · ${holds} on hold`} · ${gaps} ${gaps === 1 ? 'needs' : 'need'} approval${overdue > 0 &&
          html` · <span class="report-urgent">${overdue} overdue</span>`}`,
        description: 'One row per certificate with a renewal on hold, a renewal or upload due, or a gap in standing approval. Deadlines include future approvals.',
        columns: ['Certificate', 'Next step', 'Renewal schedule', 'Inventory expiry'],
        cells: ({ c, due }) => held(c)
          ? [certificateName(c), html`${chip('warning', 'Expiry did not advance')}<small>Check the CA subscription and profile.</small>${alertFor(c)}`,
            'On hold', when(c.notAfter)]
          : [certificateName(c), html`${needsApproval(c)
          ? chip(Date.parse(due) <= now ? 'error' : 'warning', Date.parse(due) <= now ? 'Approval overdue' : 'Approval needed')
          : certificateStatus(c)}<small>${needsApproval(c) ? 'Approval by ' : 'Due since '}${when(due)}</small>${alertFor(c)}`,
          html`${c.renewalSource === 'manual' ? 'CSR preparation' : 'Renewal starts'}<small>${when(c.renewalStartsAt)}</small>`,
          when(c.notAfter, { none: 'No expiry date' })],
        empty: html`<p>${inventory.length ? 'No renewals or uploads are due and no approval gaps were reported.'
          : 'Renewal deadlines appear here after certificates are issued.'}</p>`,
      },
      {
        id: 'deliveries', label: 'Delivery endpoints', rows: probes, heading: 'Delivery probe results',
        note: probes?.length ? expirySummary(probes, now, probes.filter(probeIssue).length) : 'No probe endpoints in delivery plans',
        description: 'Last checks from the newest plan for each current place. Fingerprints compare against the delivery version. Open an endpoint to inspect the delivery.',
        columns: ['Endpoint', 'Served expiry', 'Inventory expiry', 'Fingerprint', 'Trust and name'],
        cells: probeCells,
        empty: html`<p>No delivery endpoints to report. A place without a probe cannot confirm a served expiry. <a href="#deployments">Open deliveries</a></p>`,
      },
    ];
    if (monitors !== undefined) groups.push({
      id: 'monitors', label: 'Watched services', rows: monitors, heading: 'Monitored services',
      note: monitors?.length ? expirySummary(monitors, now) : 'No endpoints configured',
      description: 'Only successful, active checks count toward expiry totals. Open a service to see its fingerprint, trust and name checks.',
      columns: ['Endpoint', 'Monitoring', 'Observed expiry', 'Inventory expiry'],
      cells: monitorCells,
      empty: html`<p>No watched services. <a href="#discovery/monitored-endpoints">Open watched services</a> to review monitoring options.</p>`,
    });
    return groups;
  }

  function reviewPanel(group, now, filter) {
    const { rows, heading, description, columns, cells } = group;
    if (!rows) return panel(heading, html`<p>${group.label} could not be loaded. Expiry counts are unavailable.</p>
      <button type="button" data-report-retry>Try again</button>`);
    if (!rows.length) return panel(heading, group.empty);
    const within = (days) => (row) => row.expires > now && row.expires <= now + days * day;
    const filters = group.id === 'renewals' ? [
      ['all', 'All renewal work', () => true],
      ['due', 'Due now', ({ c }) => c.state === 'renewal_due'],
      ['approval', 'Approval needed', ({ c }) => needsApproval(c)],
      ['overdue', 'Approval overdue', ({ c, due }) => needsApproval(c) && Date.parse(due) <= now],
    ] : [
      ['all', 'All dates', () => true],
      ['expired', 'Expired', (r) => r.expires <= now],
      ['week', 'Within 7 days', within(7)],
      ['month', 'Within 30 days', within(30)],
      ['quarter', 'Within 90 days', within(90)],
      ['unknown', group.id === 'inventory' ? 'No expiry date' : 'Unknown expiry', (r) => r.expires === Infinity],
    ];
    if (group.id === 'inventory') filters.push(
      ['revoked', 'Revoked', ({ c }) => c.state === 'revoked'],
      ['failed', 'Failed places', ({ c }) => c.failedBindings > 0],
    );
    if (group.id === 'deliveries') filters.push(['tls', 'TLS issues', probeIssue]);
    const selected = filters.find(([id]) => id === filter) || filters[0];
    const matching = rows.filter(selected[2]);
    const actions = html`<label class="report-filter">Show
      <select id="report-filter">${filters.map(([id, label, test]) => html`<option value="${id}" ${id === selected[0] && html`selected`}>
        ${label} (${rows.filter(test).length})</option>`)}</select></label>`;
    const results = (list) => table(columns, list.map((item) => cells(item, now)), heading + ' · ' + selected[1]);
    return panel(heading, html`<p class="muted report-description">${description}</p>
      ${matching.length ? results(matching.slice(0, 5)) : html`<p>No results for this filter. Choose another option under Show.</p>`}
      ${matching.length > 5 && html`<details class="report-data" data-detail="report-${group.id}-${selected[0]}">
        <summary id="report-more">Show ${count(matching.length - 5, 'more result')}</summary>${results(matching.slice(5))}
      </details>`}`, { actions, count: matching.length });
  }

  function dashboard(groups, params, now) {
    const selected = groups.find((group) => group.id === params.report) || groups[0];
    return html`<div class="report-summary" role="group" aria-label="Choose a report">
      ${groups.map((group) => html`<button type="button" id="report-${group.id}" data-report="${group.id}"
        aria-controls="report-detail" aria-pressed="${group === selected}">
        <span>${group.label}</span>
        <strong>${group.rows ? group.rows.length.toLocaleString() : '—'}</strong>
        <small>${group.rows ? group.note : 'Data unavailable'}</small>
      </button>`)}
    </div>
    <div class="visually-hidden" role="status" id="report-selection"></div>
    <div id="report-detail">${reviewPanel(selected, now, params.filter)}</div>`;
  }

  // Parse only into inert template content. Rebuild the two server templates from text and
  // known display elements; never attach a response node, script, stylesheet or event attribute.
  const reportTags = new Set('main header h1 h2 p div button span strong small bdi table colgroup col thead tbody tr th td section a footer'.split(' '));
  function copyReport(node, doc, depth = 0) {
    if (node.nodeType === 3) return doc.createTextNode(node.textContent);
    if (depth > 24 || !reportTags.has(node.localName)) throw new Error('Unexpected report structure');
    const copy = doc.createElement(node.localName);
    for (const attr of ['aria-label', 'aria-labelledby', 'aria-describedby', 'scope', 'colspan', 'data-label']) {
      if (node.hasAttribute(attr)) copy.setAttribute(attr, node.getAttribute(attr));
    }
    if (/^(services|service-\d+|identity-\d+|report-end|report-print)$/.test(node.id)) copy.id = node.id;
    if (/^(print-help( report-actions)?|print-context|report-totals|service-identity)$/.test(node.className)) copy.className = node.className;
    if (node.getAttribute('tabindex') === '-1') copy.tabIndex = -1;
    if (node.localName === 'a' && /^#(services|service-\d+)$/.test(node.getAttribute('href'))) {
      // A relative hash in about:blank can navigate back to the console instead.
      copy.href = 'about:blank' + node.getAttribute('href');
    }
    if (node.localName === 'button') copy.disabled = true;
    for (const child of node.childNodes) copy.append(copyReport(child, doc, depth + 1));
    return copy;
  }

  V.reportPreview = (tenant) => {
    const tab = window.open('', '_blank');
    if (!tab) return null;
    tab.opener = null;
    const doc = tab.document;
    const active = () => {
      try { return !tab.closed && tab.document === doc; } catch { return false; }
    };
    doc.documentElement.dataset.theme = document.documentElement.dataset.theme;
    doc.title = `Reports · Tenant: ${tenant}`;
    doc.body.textContent = 'Loading report…';
    return {
      close() { if (active()) tab.close(); },
      show(source, kind) {
        if (!active()) return;
        const history = kind === 'historyPrint';
        const title = history ? 'Live check history' : 'Certificate compliance';
        const template = document.createElement('template');
        template.innerHTML = source;
        const main = template.content.querySelector('main');
        if (main?.querySelector('header h1')?.textContent !== title || !main.lastElementChild?.matches('footer#report-end'))
          throw new Error('Incomplete report');
        const report = copyReport(main, doc);
        report.querySelector('h1').append(` · Tenant: ${tenant}`);
        for (const context of report.querySelectorAll('.print-context th')) context.append(` · Tenant: ${tenant}`);
        const print = report.querySelector('button#report-print');
        if (print && typeof tab.print === 'function') {
          print.addEventListener('click', () => { if (active()) tab.print(); });
          print.disabled = false;
        }
        doc.documentElement.lang = 'en';
        doc.title = `${title} · Tenant: ${tenant}`;
        for (const href of ['/theme.css', '/reports.css']) {
          const css = doc.createElement('link');
          css.rel = 'stylesheet';
          css.href = href;
          doc.head.append(css);
        }
        doc.body.className = history ? 'compliance check-history' : 'compliance';
        doc.body.replaceChildren(report);
      },
    };
  };

  const sampleNotice = html`<p class="muted">Downloads are available on a signed-in instance.</p>`;
  function downloadLink(sample, format, subject, path, kind, label = format) {
    if (sample) return html`<button type="button" disabled>${label}</button>`;
    const description = label === format ? `Download ${subject} (${format})` : label;
    return V.app?.session?.activeTenantId ? V.fileButton(kind, label, { description })
      : html`<a class="button" href="${path}" aria-label="${description}" download>${label}</a>`;
  }
  function inventoryFiles(sample, fullLabel = false) {
    return ['CSV', 'JSON'].map(format => downloadLink(sample, format, 'certificate inventory',
      '/api/v1/reports/certificates?format=' + format.toLowerCase(), 'inventory' + format, fullLabel ? 'All certificates, ' + format : format));
  }

  function downloads(sample) {
    const split = !sample && V.app?.session?.activeTenantId;
    return html`${sample && sampleNotice}
      <div class="report-downloads">
        <div class="report-download-row">
          <div><h3>Certificate inventory</h3><p>All visible certificates, including those outside the table filter. Includes renewal dates, place verification counts, and whether it is of a service or a device.</p></div>
          <div class="report-download-actions">
            ${inventoryFiles(sample)}
          </div>
        </div>
        <div class="report-download-row">
          <div><h3>Certificate compliance</h3><p>Review expiry, renewal, outdated versions and chain trust for all visible certificates. Open the report to print or save a PDF.</p></div>
          <div class="report-download-actions">
            ${sample ? html`<button disabled>Print / PDF</button>`
              : split ? V.fileButton('compliancePrint', 'Print / PDF', { description: 'Print / PDF for certificate compliance (opens in a new tab)' })
              : html`<a class="button" href="/api/v1/reports/certificates?view=compliance&amp;format=html" target="_blank" rel="noopener" aria-label="Print / PDF for certificate compliance (opens in a new tab)">Print / PDF</a>`}
            ${downloadLink(sample, 'CSV', 'certificate compliance', '/api/v1/reports/certificates?view=compliance&format=csv', 'complianceCSV')}
          </div>
        </div>
        <div class="report-download-row">
          <div><h3>Expiry calendar</h3><p>Import the next 90 days of certificate expiries, renewal starts, and CSR dates. Devices are one entry for each profile and day.</p></div>
          <div class="report-download-actions">
            ${downloadLink(sample, 'iCalendar', 'expiry calendar', '/api/v1/reports/expiry.ics', 'expiryICS')}
          </div>
        </div>
        <form class="report-range report-history" ${!split && html`action="/api/v1/reports/certificates" method="get"`} rel="noopener" aria-labelledby="history-title">
          <fieldset class="report-download-row" ${sample && html`disabled`} aria-describedby="history-range">
            <legend class="visually-hidden">Live check history date range and format</legend>
            <input type="hidden" name="view" value="history" />
            <div class="report-audit-description">
              <h3 id="history-title">Live check history</h3>
              <p id="history-range">Review pass rates, failures and gaps by service. Retained checks cannot establish uptime.
                Choose up to 366 days or leave both dates blank for the last 30 days. Open the report to print or save a PDF.</p>
            </div>
            <div class="report-audit-dates">
              <label for="history-from">From (UTC)<input id="history-from" name="from" type="date" aria-describedby="history-error" /></label>
              <label for="history-to">Before (UTC)<input id="history-to" name="to" type="date" aria-describedby="history-error" /></label>
            </div>
            <div class="report-download-actions">
              <button type="submit" name="format" value="html" formtarget="_blank" aria-label="Print / PDF for live check history (opens in a new tab)">Print / PDF</button>
              <button type="submit" name="format" value="csv" aria-label="Download live check history (CSV)">CSV</button>
            </div>
          </fieldset>
          <p id="history-error" class="field-error" role="alert"></p>
        </form>
        ${may('read') && html`<form class="report-range report-audit" ${!split && html`action="/api/v1/reports/audit" method="get"`} aria-labelledby="report-audit-title">
          <fieldset class="report-download-row" ${sample && html`disabled`} aria-describedby="report-audit-range">
            <legend class="visually-hidden">Audit date range and format</legend>
            <div class="report-audit-description">
              <h3 id="report-audit-title">Audit history</h3>
              <p id="report-audit-range">Includes hashes for offline verification. Choose up to 366 days or leave both dates blank for the last 30 days.</p>
            </div>
            <div class="report-audit-dates">
              <label for="report-from">From (UTC)<input id="report-from" name="from" type="date" aria-describedby="report-audit-error" /></label>
              <label for="report-to">Before (UTC)<input id="report-to" name="to" type="date" /></label>
            </div>
            <div class="report-download-actions">
              <button type="submit" name="format" value="csv" aria-label="Download audit history (CSV)">CSV</button>
              <button type="submit" name="format" value="jsonl" aria-label="Download audit history (JSONL)">JSONL</button>
            </div>
          </fieldset>
          <p id="report-audit-error" class="field-error" role="alert"></p>
        </form>`}
      </div>`;
  }

  async function optional(name) {
    try {
      return await V.api.call(name);
    } catch (error) {
      if (error.status === 401 || error.updateHold) throw error;
      return null;
    }
  }
  async function optionalList(name, field) {
    const result = await optional(name);
    return Array.isArray(result?.[field]) ? result[field] : null;
  }

  const canReadInventory = (teams) => !V.ui.tenantDirectoryReadOnly() &&
    (may('read') || (V.ui.role() === 'scoped' && teams.length > 0));

  async function reportData(trustOnly) {
    const teams = V.ui.role() === 'scoped' ? (await V.teamAccess()).teams : [];
    if (!canReadInventory(teams)) return { noAccess: true };
    let counts;
    const [certificates, alerts, endpoints] = await Promise.all([
      trustOnly ? optionalList('reportCertificates', 'certificates') : V.api.call('reportCertificates').then((r) => { counts = r.counts; return r.certificates; }),
      trustOnly ? undefined : optionalList('alerts', 'alerts'),
      may('read') && !V.api.isSample() ? optionalList('monitorEndpoints', 'endpoints') : undefined,
    ]);
    const inventory = new Map((certificates || []).map((c) => [c.id, c]));
    const deployments = certificates?.some((c) => c.totalBindings) ? await optionalList('deployments', 'deployments') : [];
    // Refresh time-based filters on the shell's poll even when the API data is unchanged.
    return { certificates, counts, alerts, minute: Math.floor(clock.now() / 60000),
      probes: certificates && deployments && deliveryProbes(deployments, inventory),
      monitors: endpoints && monitorRows(endpoints, inventory) };
  }

  function trustEvidence(row) {
    const { e, deliveryId, status } = row;
    const checked = deliveryId ? e.checkedAt : e.lastCheckedAt;
    const missing = deliveryId ? row.unavailable : e.paused || e.lastStatus !== 'observed' ? status
      : !validTime(checked) || !e.lastTrust ? 'Probe details unavailable' : '';
    const result = deliveryId ? e.chainResult : e.lastTrust?.chainResult;
    const chain = !missing && Object.hasOwn(V.pieces.CHAIN, result) && result !== 'unreachable' ? result : null;
    return { row, checked, missing, chain };
  }

  const observedIssuer = ({ row: { e, deliveryId }, missing }) => (missing ? '' : deliveryId ? e.servedIssuer : e.lastTrust?.issuer);
  function trustCells(item, now, issuer) {
    const { row, checked, missing, chain } = item;
    const { e, c, deliveryId, consumer, version, conflict } = row;
    const service = deliveryId
      ? html`<a href="#deployments/${encodeURIComponent(deliveryId)}"><strong>${V.model.addressOf(e)}</strong></a>
          <small>${consumer} · Version ${version}</small>`
      : html`<a href="#discovery/monitored-endpoints/${encodeURIComponent(e.id)}"><strong>${e.name}</strong></a>
          <small>${e.address} · ${e.protocol}</small>`;
    const roots = !deliveryId && e.lastTrust?.trustRoots;
    const name = deliveryId ? e.nameMatch : e.lastTrust?.nameMatches;
    const comparison = !deliveryId ? (e.certificateId ? 'See endpoint' : 'No linked certificate')
      : missing ? 'Unknown' : conflict ? chip('warning', 'Conflicting evidence')
      : V.pieces.leafCheck(e, e.fingerprintMatch, `Matches v${version}`, `Differs from v${version}`);
    return [
      html`${service}${e.sni && e.sni !== e.host && html`<small>TLS name ${e.sni}</small>`}
        ${missing && html`<small>${chip('neutral', missing)}</small>`}
        ${validTime(checked) && html`<small>Checked ${when(checked)}</small>`}`,
      html`${issuer(observedIssuer(item))}
        ${c?.caProfile && html`<small>Configured CA · ${c.caProfile}</small>`}`,
      missing ? 'Unknown' : observedExpiry(row.expiry, now),
      missing ? 'Unknown' : html`${chain ? chip(...V.pieces.CHAIN[chain]) : 'Unknown'}
        ${roots?.length > 0 && html`<small>Root sets checked · ${roots.map((r) => r.replaceAll('_', ' ')).join(', ')}</small>`}`,
      missing || typeof name !== 'boolean' ? 'Unknown' : name ? 'Matches' : chip('error', 'Mismatch'),
      comparison,
    ];
  }

  function trustPanel(heading, rows, description, emptyText, now) {
    if (!rows) return panel(heading, html`<p role="status">Results unavailable. ${V.ui.button('Try again', { action: 'reload-view' })}</p>`);
    if (!rows.length) return panel(heading, html`<p>${emptyText}</p>`);
    const evidence = rows.map(trustEvidence), issuer = V.ui.issuers(evidence.map(observedIssuer));
    const trusted = evidence.filter((x) => x.chain === 'trusted').length;
    const unknown = evidence.filter((x) => !x.chain).length;
    return panel(heading, html`<p class="muted report-description">${description}</p>
      <p><strong>Chain checks</strong> · ${trusted} trusted · ${rows.length - trusted - unknown} failed · ${unknown} unknown</p>
      ${table(['Service', 'Observed issuer', 'Served expiry', 'Chain at check', 'TLS name', 'Fingerprint'],
        evidence.map((item) => trustCells(item, now, issuer)), heading + ' · VERNIMP probe results')}`, { count: rows.length });
  }

  V.views['service-trust'] = {
    section: 'reports',
    parent: ['reports', 'Reports'],
    title: 'Service trust',
    load: () => reportData(true),
    render({ noAccess, probes, monitors }) {
      if (noAccess) return title('Service trust', 'You need read access to a team to see its services.');
      const now = V.current?.loadedAt || clock.now();
      return html`<div class="reports-page service-trust">${title('Service trust',
        'Each result describes what VERNIMP saw at the time of the check. Trust on other machines, browsers and applications is unknown.')}
        ${trustPanel('Delivery endpoints', probes,
          'Addresses come from the latest delivery plan for each current place and may have changed since. The issuer comes from a stored leaf with the observed fingerprint. A match alone does not establish trust.',
          'No delivery probes to show. A place without a live check has no observed trust result.', now)}
        ${monitors !== undefined && trustPanel('Watched services', monitors,
          'The issuer comes from the served leaf. Open a service to review the chain and any linked fingerprint comparison.',
          html`No watched services. <a href="#discovery/monitored-endpoints">Review monitoring</a>`, now)}
      </div>`;
    },
  };

  V.views['reports-inventory'] = {
    section: 'reports',
    title: 'Reports',
    holdRefresh: V.ui.rowMenuOpen,
    load: () => reportData(false),
    exportMenu(teams) {
      if (!canReadInventory(teams)) return '';
      const sample = V.app.mode === 'sample';
      return html`<button type="button" popovertarget="certificate-export">${V.ui.shape('download')}Export</button>
        <div id="certificate-export" class="connection-more" popover role="group" aria-label="Export">
          ${sample && sampleNotice}
          <p id="export-scope" class="muted" hidden>Search and filters do not limit the file.</p>
          ${inventoryFiles(sample, true)}
        </div>`;
    },
    render(data, params = {}) {
      if (data.noAccess) return title('Reports', 'You need read access to a team to see its certificates and reports.');
      const { certificates, counts, alerts } = data;
      const from = V.current?.loadedAt || clock.now();
      const until = from + 90 * day;
      const alertFor = alertLookup(alerts);
      const groups = reviewGroups(data, from, alertFor);
      const bindings = bindingTotal(certificates);
      const weeks = scheduledWeeks(certificates, from, until);
      return html`<div class="reports-page">${title('Reports',
        html`${!may('read') && 'Your teams · '}${counts?.devices > 0 ? `${counts.total.toLocaleString()} certificates, ${counts.devices.toLocaleString()} of them of clients and devices` : count(certificates.length, 'certificate')} · ${count(bindings.total, 'binding')} · As of ${when(new Date(from).toISOString())}`,
        html`${V.ui.linkButton('Service trust', '#reports/trust')}
          <button type="button" data-jump="report-agenda">90-day agenda</button>
          <button type="button" data-jump="report-downloads">Downloads</button>`)}
        ${may('read') && V.customerReports.tabs('inventory')}
        ${!alerts && html`<div class="report-warning" role="status">Alert details are unavailable. Certificate dates are still shown.
          <button type="button" data-report-retry>Try again</button></div>`}
        ${dashboard(groups, params, from)}
        ${devicePanel(counts)}
        ${inventoryCharts(certificates, bindings)}
        ${weeks.some((week) => week.entries.length) && timeline(weeks, from, until)}
        ${agenda(weeks, alertFor, from, certificates.length > 0)}
        ${panel('Downloads', downloads(V.app.mode === 'sample'), { id: 'report-downloads' })}
      </div>`;
    },
    bind(main, data, params) {
      if (data.noAccess) return;
      const page = $('.reports-page', main);
      const now = V.current.loadedAt;
      const detail = $('#report-detail', page);
      const show = () => {
        const groups = reviewGroups(data, now, alertLookup(data.alerts));
        const group = groups.find((g) => g.id === params.report) || groups[0];
        put(detail, reviewPanel(group, now, params.filter));
        $('#report-selection', page).textContent = $('h2', detail).textContent.trim();
      };
      page.addEventListener('click', async (event) => {
        const retry = event.target.closest('[data-report-retry]');
        if (!retry || retry.disabled) return;
        retry.disabled = true;
        retry.textContent = 'Refreshing…';
        await V.app.reload();
        if (retry.isConnected) {
          retry.disabled = false;
          retry.textContent = 'Try again';
        }
      });
      for (const button of page.querySelectorAll('[data-jump]')) {
        button.addEventListener('click', () => {
          const heading = $('#' + button.dataset.jump, page);
          heading.tabIndex = -1;
          heading.focus();
          heading.scrollIntoView({ block: 'start' });
        });
      }
      for (const button of page.querySelectorAll('[data-report]')) {
        button.addEventListener('click', () => {
          if (button.getAttribute('aria-pressed') === 'true') return;
          params.report = button.dataset.report;
          params.filter = 'all';
          for (const option of page.querySelectorAll('[data-report]')) option.setAttribute('aria-pressed', String(option === button));
          show();
        });
      }
      detail.addEventListener('change', (event) => {
        if (event.target.id !== 'report-filter') return;
        params.filter = event.target.value;
        show();
        $('#report-filter', page).focus({ preventScroll: true });
      });
      for (const form of page.querySelectorAll('.report-range')) {
        const history = form.classList.contains('report-history');
        const fromKey = history ? 'historyFrom' : 'from';
        const toKey = history ? 'historyTo' : 'to';
        const problem = $('.field-error', form);
        const { from, to } = form.elements;
        from.value = params[fromKey] || '';
        to.value = params[toKey] || '';
        form.addEventListener('input', () => {
          params[fromKey] = from.value;
          params[toKey] = to.value;
          problem.textContent = '';
          from.removeAttribute('aria-invalid');
        });
        form.addEventListener('submit', (event) => {
          const now = clock.now();
          const start = from.value ? fromDay(from.value) : null;
          const end = to.value ? fromDay(to.value) : now + 1;
          const message = start === null ? '' : start >= end ? 'Choose a start date before the end date.'
            : history && start > now ? 'Choose a start date in the past.'
            : end - start > 366 * day ? 'Choose a date range of 366 days or fewer.' : '';
          if (!message) {
            if (!V.app?.session?.activeTenantId && !V.app?.tenantClosed) return;
            event.preventDefault();
            const submit = event.submitter;
            const kind = submit?.value === 'csv' ? (history ? 'historyCSV' : 'auditCSV')
              : history && submit?.value === 'html' ? 'historyPrint'
              : !history && submit?.value === 'jsonl' ? 'auditJSONL' : null;
            if (kind) V.exportFile(submit, { kind, from: from.value, to: to.value });
            return;
          }
          event.preventDefault();
          problem.textContent = message;
          from.setAttribute('aria-invalid', 'true');
          from.focus();
        });
      }
    },
  };
})();
