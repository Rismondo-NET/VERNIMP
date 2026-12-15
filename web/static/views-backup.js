// Verified backup metadata and restore review. Neither screen contacts a target.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, when, panel, table, empty, button, linkButton, may, roleReason } = ui;
  const read = (name, id) => api.call(name, id ? { params: { id } } : {});
  const restoreIsOpen = (alerts) => alerts.some((a) => a.state === 'open' && a.condition === 'restored');
  let creating = false;

  function manualResult(result) {
    if (!result) return '';
    const name = result.name && html`<code class="break">${result.name}</code>`;
    if (result.outcome === 'unconfirmed') return html`<div class="notice" id="backup-unconfirmed">
      <p><strong>Last manual backup unconfirmed.</strong> ${when(result.recordedAt)}</p>
      <p>The audit log does not confirm success. ${name ? html`Look for ${name} in the server’s backups folder.` : 'An archive may exist in the server’s backups folder. No archive name was recorded.'}
        Compare the folder with <a href="#history">audit history</a> before starting another backup.</p>
    </div>`;
    if (result.outcome === 'failed') return html`<p class="notice"><strong>Last manual backup failed.</strong> ${when(result.recordedAt)}
      Check the audit history, available disk space and service account access on the server.</p>`;
    if (result.outcome === 'created') return html`<p>Last manual backup recorded ${when(result.recordedAt)}. ${name}</p>`;
    return '';
  }

  function backupControls(status, review) {
    if (!status || api.isSample()) return '';
    if (!may('manage')) return html`<p class="hint">A console administrator can create a backup here.</p>`;
    const manual = status.manualBackup;
    const state = review?.open ? 'restore' : manual?.state;
    const reasons = {
      running: 'The server is creating and checking a backup.',
      recent: 'Wait one minute after the backup, then refresh status.',
      unconfirmed: 'Wait one minute, then refresh status. Refreshing does not start another backup.',
      restore: 'Finish the restore review before creating a new backup.',
      audit: html`Review the <a href="#history">audit history</a> against independent records. Ask the host administrator to investigate the audit alert before taking a new backup.`,
      update: html`Check <a href="#settings/updates">Platform updates</a> and finish any recovery on the server first.`,
      storage: 'Ask the server administrator to check the backups folder in the data directory. Symbolic links are unsupported.',
    };
    const ready = state === 'ready' && !!manual.revision && !creating;
    const unconfirmed = manual?.lastResult?.outcome === 'unconfirmed';
    const readyHint = unconfirmed ? 'Back up now creates a separate archive.'
      : 'Save a verified archive in the backups folder on this server. Copy it off the host separately.';
    return panel('Manual backup', html`<div id="backup-controls">
      <div class="break" role="status" id="backup-result">
        ${!creating && manualResult(manual?.lastResult)}
        <p>${creating ? 'Creating and checking the archive…' : ready ? readyHint
          : reasons[state] || 'Console backup is unavailable. Ask the server administrator to check the installation and backup service.'}</p>
      </div>
      <div class="actions">
        ${ready && button('Back up now', { action: 'create-backup', tone: unconfirmed ? '' : 'primary' })}
        ${button('Refresh status', { action: 'reload-view' })}
      </div>
    </div>`);
  }

  V.actions.register('create-backup', async (el) => {
    const { data, token } = V.current;
    const manual = data?.status?.manualBackup;
    if (creating || !may('manage') || api.isSample() || data?.review?.open || manual?.state !== 'ready' || !manual.revision) return;
    const result = ui.$('#backup-result');
    creating = true;
    el.disabled = true;
    result.textContent = 'Creating and checking the archive…';
    try {
      const archive = await api.call('createBackup', { body: { revision: manual.revision } });
      if (token !== V.current.token) return;
      if (!archive?.authenticated || !archive.name) throw new Error();
      result.textContent = 'Backup created and verified. Copy the archive off the host.';
      ui.toast('Backup created and verified. Copy the archive off the host.', { tone: 'success' });
      creating = false;
      await V.app.reload();
    } catch (error) {
      if (token !== V.current.token || error.status === 401) return;
      result.setAttribute('role', 'alert');
      result.textContent = error.updateHold ? 'A platform update is running. Check Platform updates before starting a backup.'
        : error.status === 409 ? error.message.replace(/^conflict: /, '').replace(/^./, c => c.toUpperCase())
        : error.status === 403 ? 'Sign in as an administrator and refresh backup status.'
        : 'The server did not confirm the backup. Refresh status and check the last manual backup against the server’s backups folder before starting another.';
    } finally {
      creating = false;
    }
  });

  function recoveryCopy(status, policy) {
    if (!status) return 'Backup status is unknown. Read status again.';
    const archive = status.lastBackup;
    if (!archive) return 'No archive recorded. Create and check a backup first.';
    if (!archive.authenticated) return 'Archive not authenticated. Obtain an authenticated backup first.';
    const age = status.ageSeconds;
    const days = policy?.backupMaxAgeDays;
    if (!Number.isSafeInteger(age) || age < 0 || !Number.isInteger(days) || days < 0) {
      return 'Backup age or policy unknown. Check the archive time and policy.';
    }
    if (Date.parse(archive.createdAt) > Date.parse(status.maintenance?.checkedAt)) {
      return 'Archive time is ahead of the work check. Check the server clock and refresh status.';
    }
    if (days === 0) return 'Age warning off. Check the archive time against your recovery plan.';
    if (age > days * 86400) return 'Backup older than policy allows. Create and check a new backup.';
    return '';
  }

  function maintenance(status, policy, review) {
    if (!may('manage') || api.isSample()) return '';
    const m = status?.maintenance;
    const known = m && Number.isFinite(Date.parse(m.checkedAt)) && typeof m.quarantined === 'boolean'
      && [m.running, m.queued, m.inProcess].every((n) => Number.isSafeInteger(n) && n >= 0);
    const manual = status?.manualBackup;
    const held = review?.open || m?.quarantined || manual?.state === 'restore' || status?.revocationReconciliationRequired;
    const copy = recoveryCopy(status, policy);
    const checkManual = !['ready', 'recent'].includes(manual?.state)
      || ['failed', 'unconfirmed'].includes(manual?.lastResult?.outcome);
    const wait = held || !known || m.blocker || m.running || m.queued || m.inProcess || copy || checkManual;
    return panel('Planned maintenance', html`
      <p><strong>${wait ? 'Postpone the handover.' : 'Complete the manual checks before handover.'}</strong>
        ${known && html`Work checked ${when(m.checkedAt)}.`}</p>
      <dl class="definition">
        <div><dt>Restore quarantine</dt><dd>${held ? 'Active. Finish the restore review first.'
          : known ? 'No open quarantine reported.' : 'Unknown. Refresh status before proceeding.'}
          ${status?.revocationReconciliationRequired && 'Reconcile missing revocations before acknowledgement.'}</dd></div>
        <div><dt>Background jobs</dt><dd>${known ? html`${m.running} running · ${m.queued} queued · ${m.inProcess} active in this process. Counts can overlap.
          ${(m.running || m.queued || m.inProcess) > 0 && html`<a href="#jobs">Review jobs</a> and wait for work to finish.`}`
          : 'Work status unknown. Refresh status and check the server.'}</dd></div>
        ${known && html`<div><dt>Other operations</dt><dd>${m.blocker
          ? html`${m.blocker.reason || 'Unresolved work. Refresh status.'} ${m.blocker.jobId && html`<a href="#jobs/${m.blocker.jobId}">Review the blocking job</a>`}`
          : 'The update check reports no blocking host operation, agent update or notification.'}</dd></div>`}
        <div><dt>Recovery copy</dt><dd>${copy || 'Authenticated archive recorded within the age limit.'}
          ${status && checkManual && 'Check Manual backup before proceeding.'}</dd></div>
      </dl>
      <p>This snapshot does not pause work. Verify the off-host copy, separate key and restore rehearsal.
        VERNIMP has no automatic failover. Isolate the original writer before starting a replacement.</p>`);
  }

  function backupSummary(status, policy) {
    const b = status?.lastBackup;
    return html`${!status ? html`<div class="notice" id="backup-status-unread" role="alert"><p><strong>Backup status could not be read.</strong> The last verified backup is unknown. Reading it again changes nothing on the server.</p>
      <div class="actions">${button('Read status again', { action: 'reload-view' })}</div></div>` : b ? html`<dl class="definition">
      <div><dt>${b.authenticated ? 'Last verified backup' : 'Last recorded backup'}</dt><dd>${when(b.createdAt)}<small class="break">${b.name}</small>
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
    holdRefresh: () => creating,
    busy: ({ status }) => status?.manualBackup?.state === 'running',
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
      return html`${V.settingsTitle('backup', 'Create a local archive and review the inventory after a restore.')}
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
        ${backupControls(status, review)}
        ${maintenance(status, policy, review)}
        ${panel('Backup history', backupSummary(status, policy))}
        ${panel('External backup', html`<p><strong>Store the key separately.</strong> Exclude the key-encryption key from the external backup job. Save it once in a separately controlled secret store or on protected offline media.</p>
          ${status?.hookAvailable ? html`<p>For the standard data directory, have the server administrator run <code class="break">/bin/sh /opt/vernimp/current/deploy/backup-hook.sh</code> as root before the external job. Stop the job if the hook fails. With a custom data directory, check the hook’s output location first.</p>`
            : status && html`<p>The backup hook is unavailable on this server. Check the installed release before scheduling an external job.</p>`}
          <p>Copy the archives and configuration to protected, versioned storage. The archive contains host names and audit history. Check the external job separately.</p>`)}
        ${panel('Restore an archive', html`<p>Use an isolated replacement server, the original installation key and the matching release. Stop all writers on the replacement host and follow “Restore an archive” in the recovery runbook.</p>
          <p>Keep the original archive intact. Return here after the restore to compare live systems and certificate records before lifting quarantine.</p>`)}`;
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
