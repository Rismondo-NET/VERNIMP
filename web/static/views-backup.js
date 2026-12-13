// Verified backup metadata and restore review. Neither screen contacts a target.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, when, panel, table, empty, button, linkButton, may, roleReason } = ui;
  const read = (name, id) => api.call(name, id ? { params: { id } } : {});
  const restoreIsOpen = (alerts) => alerts.some((a) => a.state === 'open' && a.condition === 'restored');

  function backupSummary(status, policy) {
    const b = status?.lastBackup;
    return html`${!status ? html`<div class="notice" id="backup-status-unread" role="alert"><p><strong>Backup status could not be read.</strong> The last verified backup is unknown. Reading it again changes nothing on the server.</p>
      <div class="actions">${button('Read status again', { action: 'reload-view' })}</div></div>` : b ? html`<dl class="definition">
      <div><dt>${b.authenticated ? 'Last verified backup' : 'Last recorded backup'}</dt><dd>${when(b.createdAt)}<small>${b.name}</small>
        ${b.authenticated ? '' : html`<small id="backup-unauthenticated"><strong>Not authenticated.</strong> This archive was made without the installation key (a legacy backup), so nothing proves it has not been altered.</small>`}</dd></div>
      <div><dt>Archive size</dt><dd>${new Intl.NumberFormat().format(b.sizeBytes)} bytes</dd></div>
      <div><dt>Audit position</dt><dd>Entry ${b.chainHead.seq}<small><code class="break">${b.chainHead.hash}</code></small></dd></div>
    </dl>` : html`<p>No verified backup has been recorded.</p>`}
    ${policy && html`<p>${policy.backupMaxAgeDays === 0 ? 'The backup age warning is off.' : `VERNIMP warns when the last verified backup is more than ${policy.backupMaxAgeDays} days old.`} ${linkButton('Change the policy', '#settings/policy')}</p>`}`;
  }

  V.backup = { backupSummary, restoreIsOpen };
  const jobWords = () => V.jobWords || { KIND_WORDS: {}, jobSubjects: async () => new Map(), subject: (names, j) => html`<code>${j.subjectId}</code>` };
  V.views['settings-backup'] = {
    section: 'settings', title: 'Backup',
    async load() {
      // An unreadable status leaves the rest of the page usable and says so; a session or update hold still stops it.
      const status = await read('backupStatus').catch((error) => {
        if (error.status === 401 || error.updateHold) throw error;
        return null;
      });
      const [policy, { alerts }] = await Promise.all([read('policy'), read('alerts')]);
      const restored = alerts.some((a) => a.condition === 'restored');
      if (!restored) return { status, policy };
      const [{ certificates }, { consumers }, { jobs }, { connectionProfiles }, { hosts }, names] = await Promise.all([...['certificates', 'consumers', 'jobs', 'connectionProfiles', 'hosts'].map((n) => read(n)), jobWords().jobSubjects()]);
      const [certs, systems] = await Promise.all([
        Promise.all(certificates.map((c) => read('certificate', c.id))),
        Promise.all(consumers.map((c) => read('consumer', c.id))),
      ]);
      return { status, policy, review: { open: restoreIsOpen(alerts), certs, systems, jobs, connectionProfiles, hosts, names } };
    },
    render({ status, policy, review }) {
      const paused = review?.systems.filter((c) => c.paused) || [];
      const uncontacted = review?.connectionProfiles.filter((p) => p.notContactedSinceRestore) || [];
      const suspended = review?.hosts.filter((h) => h.state === 'suspended') || [];
      const pending = review?.jobs.filter((j) => ['queued', 'running', 'needs_attention', 'failed'].includes(j.state)) || [];
      const pairings = review?.systems.flatMap((s) => s.bindings.map((b) => [html`<a href="#consumers/${s.id}">${s.name}</a>`, b.label, b.certificateName])) || [];
      return html`${V.settingsTitle('backup', 'Backups are taken on the server. Review a restore here before letting automatic work resume.')}
        ${review && panel('Restore review', html`<section id="restore-review">
          ${review.open ? html`<p class="notice"><strong>Restore quarantine is active.</strong> Nothing is issued or delivered.</p>` : html`<p><strong>Quarantine was acknowledged.</strong> Review and resume paused consumers one by one. Acknowledging does not resume them.</p>`}
          <p id="restore-backup-boundary" data-backup-at="${status?.restoredBackupAt || ''}">${status?.restoredBackupAt ? html`Restored backup taken at ${ui.dateTime(status.restoredBackupAt)}.` : 'The restored backup time is unavailable.'} Revocations and leaf issuance after that time are unknown.</p>
          <p>This inventory is the restored instance’s record, not a live check. Devices may serve newer certificates; approvals may have been given and renewals may have run since this backup. Compare the live systems and the CA’s records before acknowledging.</p>
          <p>The restore turned MCP off and revoked every token from the backup. Both MCP approval settings require console approval again. Create replacement tokens in <a href="#settings/mcp">Settings › MCP</a>.</p>
          <h3>Certificates and versions</h3>
          ${review.certs.length ? table(['Certificate', 'Versions held'], review.certs.map((c) => [html`<a href="#certificates/${c.id}">${c.name}</a>`, c.versions.length ? html`<ul class="plain">${c.versions.map((v) => html`<li>Version ${v.number}, expires ${when(v.notAfter)} ${ui.fingerprint(v.fingerprint)}</li>`)}</ul>` : 'None']), 'Restored certificates') : empty('No certificates recorded', '')}
          <h3>Pairings</h3>${pairings.length ? table(['Consumer', 'Binding', 'Certificate'], pairings, 'Restored pairings') : html`<p>None recorded.</p>`}
          <h3>Queued and stopped jobs</h3>${pending.length ? html`<ul class="plain">${pending.map((j) => html`<li><a href="#jobs/${j.id}">${jobWords().KIND_WORDS[j.kind] || j.kind}</a>: ${jobWords().subject(review.names, j)} · ${j.state.replaceAll('_', ' ')}</li>`)}</ul>` : html`<p>None recorded.</p>`}
          <h3>Connections not contacted since restore</h3>${uncontacted.length ? html`<ul class="plain">${uncontacted.map((p) => html`<li>${p.name}</li>`)}</ul>` : html`<p>None reported.</p>`}
          <h3>Hosts paused after restore</h3>${suspended.length ? html`<ul class="plain" id="restore-hosts">${suspended.map((h) => html`<li><a href="#hosts/${h.id}">${h.hostname}</a>: deliveries wait until a person has compared its key fingerprint and reinstated it.</li>`)}</ul>` : html`<p>None reported.</p>`}
          <h3>Paused consumers</h3>${paused.length ? html`<ul class="plain">${paused.map((c) => html`<li><a href="#consumers/${c.id}">${c.name}</a></li>`)}</ul>` : html`<p>None reported.</p>`}
          ${status?.revocationReconciliationRequired && html`<h3>Reconcile revocations before resuming</h3>
            <p class="notice">Compare the restored CA records with the last published revocation lists and independent records. Open each affected certificate and record every missing revocation before acknowledging the restore. If a version is missing, keep quarantine in place.</p>
            <a href="#certificates">Review certificates</a>`}
          ${review.open && button('Review acknowledgement…', { action: 'acknowledge-restore', allowed: may('manage') && !!status, tone: 'primary',
            reason: may('manage') ? 'Backup status could not be read, so the revocation check is unknown. Read the status again before acknowledging.' : roleReason('manage') })}
        </section>`, { tone: review.open ? 'warning' : '' })}
        ${panel('Verified backup', backupSummary(status, policy))}
        ${panel('External backup', html`<p><strong>Store the key separately.</strong> Exclude the key-encryption key from the external backup job. Save it once in a separately controlled secret store or on protected offline media.</p>
          ${status?.hookAvailable ? html`<p>Run <code class="break">/bin/sh /opt/vernimp/current/deploy/backup-hook.sh</code> before Veeam, Commvault or another tool captures the verified archives and server configuration.</p>`
            : status && html`<p>The backup hook arrives with the next update.</p>`}
          <p>See “Backing up VERNIMP with Veeam, Commvault or another tool” in the runbook for host-loss recovery.</p>`)}`;
    },
  };

  V.actions.register('acknowledge-restore', () => V.current.data.status && V.approvals.perform({
    heading: 'Acknowledge the restore',
    body: html`<p>Automatic work may resume. Consumers stay paused until you resume each one separately. Get fresh approval for production work.</p>`,
    acknowledge: V.current.data.status?.revocationReconciliationRequired
      ? 'I compared the restored inventory and queued work with live systems, checked every issuing CA and recorded all missing revocations.'
      : 'I have compared the restored inventory with the live systems and reviewed the queued work.',
    confirm: 'Acknowledge restore', hasKey: false,
    request: () => ['acknowledgeRestore', { body: { inventoryReviewed: true, ...(V.current.data.status?.revocationReconciliationRequired && { revocationsReconciled: true }) } }],
    done: 'Restore acknowledged. Consumers are still paused.', after: () => V.app.reload(),
  }));
})();
