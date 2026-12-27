// Verified backup metadata and restore review. Neither screen contacts a target.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, when, panel, table, empty, button, linkButton, may, roleReason } = ui;
  const read = (name, id) => api.call(name, id ? { params: { id } } : {});
  const restoreIsOpen = (alerts) => alerts.some((a) => a.state === 'open' && a.condition === 'restored');
  let creating = false;
  let warning = ''; // of the last backup made here
  // With separate tenants the running service backs up all of them at once. Only platform administrators read and
  // start that. A tenant sees its own restore and its own part of the last backup.
  const whole = () => ui.canManageTenants();
  const createCall = () => whole() ? 'createInstallationBackup' : 'createBackup';
  const mayCreate = () => whole() || !ui.inTenant() && may('manage');

  // The open alert of each backup folder whose last cleanup stopped, in the words of the alert.
  const stoppedCleanups = (alerts = []) => alerts.filter((a) => a.state === 'open' && String(a.condition).split(':')[0] === 'backup_retention')
    .map((a) => html`<p class="notice break" data-alert="backup_retention"><strong>Backup cleanup stopped.</strong> ${a.message}</p>`);

  function manualResult(result, incomplete) {
    if (incomplete) return html`<p class="notice"><strong>Last backup incomplete.</strong> ${incomplete}</p>`;
    if (!result) return '';
    if (whole() && result.outcome === 'unconfirmed') return html`<p class="notice" id="backup-unconfirmed"><strong>Last manual backup interrupted.</strong>
      ${when(result.recordedAt)} The next backup continues or replaces it.</p>`;
    const name = result.name && html`<code class="break">${result.name}</code>`;
    if (result.outcome === 'unconfirmed') return html`<div class="notice" id="backup-unconfirmed">
      <p><strong>Last manual backup unconfirmed.</strong> ${when(result.recordedAt)}</p>
      <p>The audit log does not confirm success. ${name ? html`Look for ${name} in the server’s backups folder.` : 'An archive may exist in the server’s backups folder. No archive name was recorded.'}
        Compare the folder with <a href="#history">audit history</a> before starting another backup.</p>
    </div>`;
    if (result.outcome === 'failed') return html`<p class="notice"><strong>Last manual backup failed.</strong> ${when(result.recordedAt)}
      Keep earlier backups. Check the audit history, disk space and service account access. For an issuing CA error, review CA generations and pending requests.</p>`;
    if (whole()) return ''; // the time of the last complete backup stands below
    if (result.outcome === 'created') return html`<p>Last manual backup recorded ${when(result.recordedAt)}. ${name}</p>`;
    return '';
  }

  function backupControls(status, review, installationAlerts) {
    if (!status || api.isSample()) return '';
    if (!mayCreate()) return html`<p class="hint">A console administrator can create a backup here.</p>`;
    const manual = status.manualBackup;
    const state = review?.open ? 'restore' : manual?.state;
    const reasons = {
      running: 'The server is creating and checking a backup.',
      recent: 'Wait one minute after the backup, then refresh status.',
      unconfirmed: 'Wait one minute, then refresh status. Refreshing does not start another backup.',
      restore: 'Finish the restore review before creating a new backup.',
      audit: html`Review the <a href="#history">audit history</a> against independent records. Ask the administrator of the server to investigate the audit alert before taking a new backup.`,
      update: html`Check <a href="#settings/updates">Platform updates</a> and finish any recovery on the server first.`,
      storage: 'Ask the server administrator to check the backups folder in the data directory. Symbolic links are unsupported.',
      ...(whole() && { audit: 'The audit log of the installation does not verify. Follow the recovery steps in the runbook first.', update: 'Finish the update on the server first.' }),
    };
    const ready = state === 'ready' && !!manual.revision && !creating;
    const unconfirmed = manual?.lastResult?.outcome === 'unconfirmed';
    const readyHint = unconfirmed ? 'Back up now creates a separate archive.'
      : whole() ? 'VERNIMP backs up the installation and every tenant each day and keeps the last 14 complete backups in the backups folder on this server. Copy the whole folder to another computer.'
      : 'Save a verified archive in the backups folder on this server. Copy it to another computer separately.';
    return panel(whole() ? 'Backup of the installation' : 'Manual backup', html`<div id="backup-controls">
      ${stoppedCleanups(installationAlerts)}
      <div class="break" role="status" id="backup-result">
        ${!creating && manualResult(manual?.lastResult, status.incomplete)}
        ${!creating && warning && html`<p class="notice"><strong>The backup is complete.</strong> ${warning}</p>`}
        ${whole() && html`<p>${V.installation.copyText(status)} ${status.maxAgeDays ? `VERNIMP warns after ${status.maxAgeDays} ${status.maxAgeDays === 1 ? 'day' : 'days'} without a backup.` : 'The age warning is off.'}</p>`}
        <p>${creating ? 'Creating and checking the archive…' : ready ? readyHint
          : reasons[state] || 'Console backup is unavailable. Ask the server administrator to check the installation and backup service.'}</p>
      </div>
      <div class="actions">
        ${ready && button('Back up now', { action: 'create-backup', tone: unconfirmed ? '' : 'primary' })}
        ${button('Refresh status', { action: 'reload-view' })}
        ${whole() && linkButton('Change the age warning', '#settings/installation')}
      </div>
    </div>`);
  }

  V.actions.register('create-backup', async (el) => {
    const { data, token } = V.current;
    const all = whole(), manual = (all ? data?.installation : data?.status)?.manualBackup;
    if (creating || !mayCreate() || api.isSample() || !all && data?.review?.open || manual?.state !== 'ready' || !manual.revision) return;
    const result = ui.$('#backup-result');
    creating = true;
    warning = '';
    el.disabled = true;
    result.textContent = 'Creating and checking the archive…';
    try {
      const archive = await api.call(createCall(), { body: { revision: manual.revision } });
      if (token !== V.current.token) return;
      if (!archive?.authenticated || !archive.name) throw new Error();
      const done = `Backup created and verified. Copy the ${all ? 'backups folder' : 'archive'} to another computer.`;
      warning = archive.warning || '';
      result.textContent = `${done} ${warning}`;
      ui.toast(`${done} ${warning}`, { tone: warning ? 'warning' : 'success' });
      creating = false;
      await V.app.reload();
    } catch (error) {
      if (token !== V.current.token || error.status === 401) return;
      // A backup of many tenants outlasts the request. The page then reads how it goes on.
      if (all && !error.status) {
        creating = false;
        return V.app.reload();
      }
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
          : 'The update check reports no blocking work on a computer, agent update or notification.'}</dd></div>`}
        <div><dt>Recovery copy</dt><dd>${copy || 'Authenticated archive recorded within the age limit.'}
          ${status && checkManual && 'Check Manual backup before proceeding.'}</dd></div>
      </dl>
      <p>This snapshot does not pause work. Verify the copy on another computer, separate key and restore rehearsal.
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
    busy: ({ status, installation }) => (installation || status)?.manualBackup?.state === 'running',
    async load() {
      const [installation, shared] = whole() ? await Promise.all([read('installationBackup'), read('installationAlerts')]) : [];
      const installationAlerts = shared?.alerts;
      if (['scoped', 'requester'].includes(ui.role())) return { installation, installationAlerts }; // no role that reads this tenant
      // An unreadable status leaves the rest of the page usable and says so; a session or update hold still stops it.
      const status = await read('backupStatus').catch((error) => {
        if (error.status === 401 || error.updateHold) throw error;
        return null;
      });
      const [policy, { alerts }] = await Promise.all([read('policy'), read('alerts')]);
      const restored = alerts.some((a) => a.condition === 'restored');
      if (!restored) return { status, policy, installation, installationAlerts, alerts };
      const [{ certificates }, { consumers }, { jobs }, { connectionProfiles }, { hosts }, names, settings] = await Promise.all([...['certificates', 'consumers', 'jobs', 'connectionProfiles', 'hosts'].map((n) => read(n)), jobWords().jobSubjects(), V.serverSettings?.restored()]);
      const [certs, systems] = await Promise.all([
        Promise.all(certificates.map((c) => read('certificate', c.id))),
        Promise.all(consumers.map((c) => read('consumer', c.id))),
      ]);
      return { status, policy, installation, installationAlerts, alerts, review: { open: restoreIsOpen(alerts), certs, systems, jobs, connectionProfiles, hosts, names, settings } };
    },
    render({ status, policy, installation, installationAlerts, alerts, review }) {
      const paused = review?.systems.filter((c) => c.paused) || [];
      const uncontacted = review?.connectionProfiles.filter((p) => p.notContactedSinceRestore) || [];
      const suspended = review?.hosts.filter((h) => h.state === 'suspended') || [];
      const pending = review?.jobs.filter((j) => ['queued', 'running', 'needs_attention', 'failed'].includes(j.state)) || [];
      const pairings = review?.systems.flatMap((s) => s.bindings.map((b) => [html`<a href="#consumers/${s.id}">${s.name}</a>`, b.label, b.certificateName])) || [];
      const words = 'Backups that hold this tenant, and the review after a restore.';
      return html`${status === undefined ? ui.title('Backup', words) : V.settingsTitle('backup', ui.inTenant() ? words : 'Create a local archive and review the inventory after a restore.')}
        ${installation?.quarantined && panel('Restore of the installation', html`<section id="installation-review">
          <p class="notice"><strong>The installation is waiting for your review.</strong> Until you release it, no tenant is added, opened, suspended or deleted, and no backup or update starts.</p>
          <p>${installation.restoredBackupAt ? html`Restored backup taken at ${ui.dateTime(installation.restoredBackupAt)}.` : 'The restored backup time is unavailable.'} Compare the <a href="#settings/tenants">tenants</a> and the platform administrators with your records since then. A tenant marked closed there was not restored.</p>
          ${installation.endedDeletions?.length > 0 && html`<p>These tenants were waiting to be deleted. The restore ended that: they stay suspended, and nothing is deleted. To delete one after all, order it again in <a href="#settings/tenants">Tenants</a> after the release.</p>
            <ul class="plain stacked" id="ended-deletions">${installation.endedDeletions.map((d) => html`<li><strong>${d.name}</strong>${d.due ? html`, was to be deleted on ${ui.date(d.due)}` : ''}</li>`)}</ul>`}
          <p>Each tenant has its own review, which an administrator of that tenant finishes on this page.</p>
          ${button('Release the installation…', { action: 'release-installation', tone: 'primary' })}
        </section>`, { tone: 'warning' })}
        ${review && panel(ui.inTenant() ? 'Restore of this tenant' : 'Restore review', html`<section id="restore-review">
          ${review.open ? html`<p class="notice"><strong>Restore quarantine is active.</strong> Nothing is issued or delivered.</p>` : html`<p><strong>Quarantine was acknowledged.</strong> Review and resume the paused deliveries one by one. Acknowledging does not resume them.</p>`}
          <p id="restore-backup-boundary" data-backup-at="${status?.restoredBackupAt || ''}">${status?.restoredBackupAt ? html`Restored backup taken at ${ui.dateTime(status.restoredBackupAt)}.` : 'The restored backup time is unavailable.'} Revocations and leaf issuance after that time are unknown.</p>
          <p>This inventory is the restored instance’s record, not a live check. Devices may serve newer certificates; approvals may have been given and renewals may have run since this backup. Compare the live systems and the CA’s records before acknowledging.</p>
          <p>The restore turned MCP off and revoked every token from the backup. Both MCP approval settings require console approval again. Create replacement tokens in <a href="#settings/mcp">Settings › MCP</a>.</p>
          ${review.settings?.length > 0 && html`<h3>Server settings that wait for you</h3><p>They allow more than this server’s start values, which apply until you decide in <a href="#settings/server">Settings › Server settings</a>.</p>
            <ul class="plain" id="restore-settings">${review.settings.map((name) => html`<li>${name}</li>`)}</ul>`}
          <h3>Certificates and versions</h3>
          ${review.certs.length ? table(['Certificate', 'Versions held'], review.certs.map((c) => [html`<a href="#certificates/${c.id}">${c.name}</a>`, c.versions.length ? html`<ul class="plain">${c.versions.map((v) => html`<li>Version ${v.number}, expires ${when(v.notAfter)} ${ui.fingerprint(v.fingerprint)}</li>`)}</ul>` : 'None']), 'Restored certificates') : empty('No certificates recorded', '')}
          <h3>Pairings</h3>${pairings.length ? table(['System', 'Place', 'Certificate'], pairings, 'Restored pairings') : html`<p>None recorded.</p>`}
          <h3>Queued and stopped jobs</h3>${pending.length ? html`<ul class="plain">${pending.map((j) => html`<li><a href="#jobs/${j.id}">${jobWords().KIND_WORDS[j.kind] || j.kind}</a>: ${jobWords().subject(review.names, j)} · ${j.state.replaceAll('_', ' ')}</li>`)}</ul>` : html`<p>None recorded.</p>`}
          <h3>Connections not contacted since restore</h3>${uncontacted.length ? html`<ul class="plain">${uncontacted.map((p) => html`<li>${p.name}</li>`)}</ul>` : html`<p>None reported.</p>`}
          <h3>Computers paused after the restore</h3>${suspended.length ? html`<ul class="plain" id="restore-hosts">${suspended.map((h) => html`<li><a href="#hosts/${h.id}">${h.hostname}</a>: deliveries wait until a person has compared its key fingerprint and resumed it.</li>`)}</ul>` : html`<p>None reported.</p>`}
          <h3>Paused deliveries</h3>${paused.length ? html`<ul class="plain">${paused.map((c) => html`<li><a href="#consumers/${c.id}">${c.name}</a></li>`)}</ul>` : html`<p>None reported.</p>`}
          ${status?.revocationReconciliationRequired && html`<h3>Reconcile revocations before resuming</h3>
            <p class="notice">Compare the restored CA records with the last published revocation lists and independent records. Open each affected certificate and record every missing revocation before acknowledging the restore. If a version is missing, keep quarantine in place.</p>
            <a href="#certificates">Review certificates</a>`}
          ${review.open && button('Review acknowledgement…', { action: 'acknowledge-restore', allowed: may('manage') && !!status, tone: 'primary',
            reason: may('manage') ? 'Backup status could not be read, so the revocation check is unknown. Read the status again before acknowledging.' : roleReason('manage') })}
        </section>`, { tone: review.open ? 'warning' : '' })}
        ${ui.inTenant() ? installation && backupControls(installation, { open: installation.quarantined }, installationAlerts) : [backupControls(status, review), maintenance(status, policy, review)]}
        ${status !== undefined && panel(ui.inTenant() ? 'Backups of this tenant' : 'Backup history', html`${stoppedCleanups(alerts)}${backupSummary(status, !ui.inTenant() && policy)}
          ${ui.inTenant() && !whole() && html`<p>VERNIMP backs up all tenants together every day. Ask a platform administrator for a backup or a restore.</p>`}`)}
        ${ui.inTenant() ? whole() && panel('Restore a lost server', html`<p>Protect the whole <code class="break">backups</code> folder off the server. It contains computer names and audit history for every tenant. Store <code class="break">/etc/vernimp/kek</code> and its version separately.</p>
          <p>Keep the old server offline. Install the same version on a new server with the old console name and standard data folder. Before creating an administrator or separating tenants, run <code class="break">sudo /opt/vernimp/current/vernimp-installer restore --archive FOLDER</code>.</p>
          <p><strong>Check every tenant before confirming.</strong> If a part is missing or damaged, stop and get an intact copy. Any tenant left out stays closed and cannot be added later.</p>`)
        : [panel('External backup', html`<p>Copy verified <code class="break">.vbackup</code> files from <code class="break">backups</code> beside the database, the configuration and the latest <code class="break">vernimp.db.erasures</code> if present. Without that list, keys deleted after the backup can return.</p>
          <p><strong>Keep the key separate.</strong> Save <code class="break">/etc/vernimp/kek</code> and its <code class="break">kek_version</code> if set. Exclude the key from the external backup job.</p>
          ${status?.hookAvailable ? html`<p>For the standard data directory, have the server administrator run <code class="break">/bin/sh /opt/vernimp/current/deploy/backup-hook.sh</code> as root before the external job. Stop the job if the hook fails. With a custom data directory, check the hook’s output location first.</p>`
            : status && html`<p>The backup hook is unavailable on this server. Check the installed release before scheduling an external job.</p>`}
          <p>Use protected, versioned storage off this server. Archives contain computer names and audit history. Check the external job separately.</p>`),
        panel('Restore an archive', html`<p>Keep the old server offline. Install the backup’s version or later on a new server with the same console name and port. Set the original key version if needed. Do not create an administrator.</p>
          <p>Run <code class="break">sudo /opt/vernimp/current/vernimp-installer restore --archive FILE</code>. Give the paths to the matching key and latest list of deleted keys. Check the instance and time before confirming.</p>
          <p>Keep the original archive intact. Sign in with your previous account and compare live systems and certificate records here before lifting quarantine.</p>`)]}`;
    },
  };

  V.actions.register('release-installation', () => whole() && V.approvals.perform({
    heading: html`Release the installation<span data-installation></span>`, // no tenant in the title
    body: html`<p>Tenants can be added, opened, suspended and deleted again, and backups and updates start again. Tenants that are still in review stay on hold.</p>`,
    acknowledge: 'I compared the tenants and the platform administrators with what changed since the backup.',
    confirm: 'Release installation', hasKey: false,
    request: () => ['releaseInstallation', { body: { inventoryReviewed: true } }],
    done: 'Installation released.', after: () => V.app.reload(),
  }));

  V.actions.register('acknowledge-restore', () => V.current.data.status && V.approvals.perform({
    heading: 'Acknowledge the restore',
    body: html`<p>${ui.inTenant() ? 'Automatic work of this tenant may resume. The installation and the other tenants keep their own review.' : 'Automatic work may resume.'} Deliveries stay paused until you resume them for each system. Get fresh approval for production work.</p>
      ${V.current.data.status?.revocationReconciliationRequired && html`<p>CAs are as they were on the day of the backup. Retire a CA again, and check its policy, if you changed it since.</p>`}
      ${V.current.data.review?.settings?.length > 0 && html`<p>These server settings from the backup still wait for you in <a href="#settings/server">Server settings</a>: ${V.current.data.review.settings.join('; ')}.</p>`}`,
    acknowledge: V.current.data.status?.revocationReconciliationRequired
      ? 'I compared the restored inventory and queued work with live systems, checked every issuing CA and recorded all missing revocations.'
      : 'I have compared the restored inventory with the live systems and reviewed the queued work.',
    confirm: 'Acknowledge restore', hasKey: false,
    request: () => ['acknowledgeRestore', { body: { inventoryReviewed: true, ...(V.current.data.status?.revocationReconciliationRequired && { revocationsReconciled: true }) } }],
    done: 'Restore acknowledged. Deliveries are still paused.', after: () => V.app.reload(),
  }));
})();
