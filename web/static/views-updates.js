// Platform updates, laid out as FLYTIMP's platform updates page: a hero with the installed version and a
// guide while nothing is under way; otherwise five stages, the step in hand and the technical details.
// Which steps are offered is the server's answer (actions). A recovery is a root command on the server,
// and the console says so.
(() => {
  'use strict';
  const V = window.Vernimp;
  const { api, ui } = V;
  const { html, chip, panel, when, button, table, fit, toast, may, roleReason, openModal, closeModal, $ } = ui;

  // The counts come with the update status. A missing summary (including an
  // older server) is different from a successful read of zero open warnings.
  V.localWarnings = (hold, compact = false) => {
    const counts = hold?.localWarnings;
    const kinds = [
      ['expiring', 'Latest certificate near or past expiry'],
      ['liveExpiring', 'Last observed certificate near or past expiry'],
      ['liveStale', 'Endpoint check missing or out of date'],
      ['windowExpiry', 'Certificate ends before deliveries resume'],
      ['windowInvalid', 'Invalid maintenance window'],
    ];
    if (!kinds.every(([key]) => Number.isSafeInteger(counts?.[key]) && counts[key] >= 0))
      return 'Local warning counts are unavailable.';
    const total = kinds.reduce((sum, [key]) => sum + counts[key], 0);
    if (!total) return 'No open local warnings recorded.';
    const headline = `${total} open local warning${total === 1 ? '' : 's'}`;
    if (compact) return headline;
    return html`<strong>${headline}</strong>
      <ul>${kinds.filter(([key]) => counts[key]).map(([key, label]) => html`<li>${label} (${counts[key]})</li>`)}</ul>
      Based on stored data. Review affected services in Alerts when the hold ends.`;
  };

  // Readers of the whole installation only, like the counts. The drawer itself belongs to the shell.
  V.heldWarningsButton = () => may('read') && button('Show expiry warnings', { action: 'show-expiry-warnings' });

  // Named by the same words as the alert each row stands for.
  const HELD_KINDS = {
    expiring: 'Certificate expires soon',
    liveExpiring: 'Served certificate near expiry',
    liveStale: 'Endpoint check out of date',
    windowExpiry: 'Certificate ends before deliveries resume',
    windowInvalid: 'Invalid maintenance window',
  };
  const HELD_ENDED = { expiring: 'Certificate has ended', liveExpiring: 'Served certificate has ended' };
  const OUT_OF_DATE_MS = 5 * 60e3;

  /**
   * The stored expiry warnings for the Alerts drawer. The server has no list to give outside a hold, and
   * nothing can be done about a row until the hold ends, so a row is text and not a link.
   */
  V.heldWarnings = ({ evaluatedAt, warnings }) => {
    const old = !evaluatedAt || ui.clock.now() - Date.parse(evaluatedAt) > OUT_OF_DATE_MS;
    const row = (w) => {
      // A window belongs to a system, or to one certificate on it.
      const name = w.certificateName || (w.kind === 'windowInvalid' && w.consumerName);
      const place = name !== w.consumerName && [w.consumerName, w.endpoint].filter(Boolean).join(' · ');
      const expired = w.expiresAt && Date.parse(w.expiresAt) <= ui.clock.now();
      return html`<li><div class="alert-item">
        <svg class="nav-icon alert-warning" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 2 20h20ZM12 10v4m0 3h.01" /></svg>
        <span class="alert-summary">
          <strong>${name || 'Name not recorded'}</strong>
          <span>${(expired && HELD_ENDED[w.kind]) || HELD_KINDS[w.kind] || 'Expiry warning'}</span>
          ${place && html`<span class="muted">${place}</span>`}
          ${w.kind !== 'windowInvalid' && html`<span>${w.expiresAt ? html`${expired ? 'Expired' : 'Expires'} ${when(w.expiresAt)}` : 'Expiry not known'}</span>
            <small>${w.lastCheckedAt ? html`Last checked ${when(w.lastCheckedAt)}` : w.kind === 'liveStale' || !w.expiresAt ? 'Never checked' : 'From the stored certificate'}</small>`}
        </span>
      </div></li>`;
    };
    return html`<section aria-labelledby="held-warnings-heading">
      <div class="held-warnings-intro">
        <h3 id="held-warnings-heading">Expiry warnings during the update</h3>
        <p>Stored data, not a live check. ${evaluatedAt ? html`Last evaluated ${when(evaluatedAt)}.` : 'Not evaluated since the server started.'}</p>
        ${old && html`<p><strong>These warnings may be out of date.</strong></p>`}
      </div>
      ${warnings.length ? html`<ul class="alert-items">${warnings.map(row)}</ul>` : html`<p class="held-warnings-intro">No open expiry warnings recorded.</p>`}
      <p class="alert-cleared-note">Other alerts return when the update ends.</p>
    </section>`;
  };

  // [tone, words]
  const STATE = {
    'Ready to check': ['neutral', 'Ready to check'],
    'Up to date': ['success', 'Up to date'],
    'Update available': ['neutral', 'Update available'],
    Preparing: ['info', 'Preparing update'],
    'Ready to install': ['success', 'Ready to install'],
    Installing: ['info', 'Installing update'],
    'Update complete': ['success', 'Update complete'],
    'Installed outside the console': ['success', 'Installed outside the console'],
    'Request unconfirmed': ['warning', 'Request unconfirmed'],
    'Update failed': ['error', 'Update failed'],
    'Recovery required': ['error', 'Recovery required'],
  };
  const STAGES = ['Check', 'Download & verify', 'Back up', 'Install', 'Restart & verify'];
  // The stage at which a cause says the update stopped.
  const STOPPED_AT = {
    update_prepare_failed: 1,
    update_manifest_unreadable: 1,
    update_manifest_schema_unsupported: 1,
    update_digest_mismatch: 1,
    update_prepare_token_unavailable: 1,
    update_prepare_staging_failed: 1,
    update_prepare_contents_invalid: 1,
    update_prepare_source_unavailable: 1,
    update_prepare_release_changed: 1,
    update_signature_missing: 1,
    update_signature_invalid: 1,
    update_trust_unavailable: 1,
    update_prepare_interrupted: 1,
    update_drain_failed: 2,
    update_backup_failed: 2,
    update_switch_failed: 3,
    update_readiness_failed: 4,
  };
  const SYMBOL = { pending: ['Pending', '–'], complete: ['Complete', '✓'], current: ['In progress', '…'], stopped: ['Stopped', '×'] };
  const GUIDE = [
    ['Download & verify', 'Check the archive digest and packaged files, and verify the signature if signing keys are configured.'],
    ['Back up', 'Before confirming, check your off-server backup and its matching key.'],
    ['Install', 'After you confirm, the updater stops the server, backs up the database and switches releases.'],
    ['Restart & verify', 'If the new release fails its startup check, the updater tries to restore the previous release and database.'],
  ];

  // The server sends the zero time for "never".
  const real = (iso) => (iso && Date.parse(iso) >= Date.parse('2000-01-01') ? iso : '');
  const kib = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MiB` : `${Math.ceil(n / 1024)} KiB`);
  const commit = (c) => c.commit ? String(c.commit).slice(0, 12) : 'unavailable';
  const DEVELOPMENT_TRUST = 'update_development_trust';
  const SIGNATURE_CAUSES = {
    update_signature_missing: 'The release has no publisher signature. Do not install the release.',
    update_signature_invalid: 'The updater could not verify the publisher signature or recovery statement. Do not install the release.',
    update_trust_unavailable: 'The server could not load its release trust keys. Do not install the release.',
  };
  const PREPARATION_CAUSES = {
    update_manifest_unreadable: 'The updater could not read or decode the release manifest.',
    update_manifest_schema_unsupported: 'This updater cannot read the release manifest format. Check the release notes for a required intermediate update.',
    update_digest_mismatch: 'The archive or a packaged file did not match its expected size or SHA-256.',
    update_prepare_token_unavailable: 'The updater could not safely read the release-source credential.',
    update_prepare_staging_failed: 'The updater could not prepare the release in its staging directory.',
    update_prepare_contents_invalid: 'The release archive or its packaged files failed validation.',
    update_prepare_source_unavailable: 'The release source is unavailable. Check connectivity and release-source access.',
    update_prepare_release_changed: 'The release no longer matches the selected version, tag commit or package requirements.',
  };
  /** A cause code from the status, as a cause block: the server's sentence where an alert carries it. */
  const causeOf = (code, alerts, tone) => {
    if (!code) return null;
    if (code === DEVELOPMENT_TRUST) {
      return { code, summary: 'This server trusts development builds. Install the release publisher pins on the server to enable managed updates.', severity: 'info', evidence: {} };
    }
    const releaseCause = SIGNATURE_CAUSES[code] || PREPARATION_CAUSES[code];
    if (releaseCause) return { code, summary: releaseCause, severity: tone, evidence: {} };
    const alert = alerts.find((a) => a.state === 'open' && a.condition === code && a.cause);
    if (alert) return alert.cause;
    const short = V.causes.CODES[code]?.short;
    return { code, summary: short ? `${short.charAt(0).toUpperCase()}${short.slice(1)}.` : `The updater reported ${code.replace(/_/g, ' ')}.`, severity: tone, evidence: {} };
  };

  const UNDER_WAY = {
    Preparing: 'The updater is downloading and checking the release. This page follows it.',
    Installing: 'The updater is installing. The console may not answer for a short time; this page follows it.',
  };
  // States in which the updater has already compared the archive with GitHub's digest and the tag commit.
  const CHECKED_STATES = new Set(['Ready to install', 'Installing', 'Update complete']);
  const PREPARED = 'The release was downloaded and checked. Installation has not started. No new check runs until it is installed or cancelled.';

  const DISCARDING = 'The updater was asked to discard the prepared release. This page follows it.';
  // The version whose console this page runs. After an update the page still runs the previous one.
  let loadedVersion = '';

  const TRUNCATED = '\n[Release notes truncated]'; // the server's mark for text after 16 KiB
  // What the reader did with the notes in view: folded them, or read on. A redraw keeps it, other notes start at the top.
  let reading = {};
  let inside = false; // whether the notes had the focus before this redraw

  // Parse each body separately. An unfinished fence or list must never swallow
  // the next version heading or the server's mark. Link ordinals are per version.
  function noteBody({ version, notes, truncated }, multiple) {
    if (!notes) return html`<p>No release notes were provided.</p>`;
    const cut = truncated && notes.endsWith(TRUNCATED);
    const body = cut ? notes.slice(0, -TRUNCATED.length) : notes;
    return html`${V.releaseNotes.render(body, multiple ? 5 : 4, multiple ? version + '-' : '')}${cut && html`<p>${TRUNCATED.trim()}</p>`}`;
  }

  function versionNotes(n) {
    const date = real(n.publishedAt)
      ? html`<time datetime="${n.publishedAt}" title="${ui.utcText(n.publishedAt)}">${ui.date(n.publishedAt)}</time>`
      : 'Date unknown';
    return html`<h4 dir="ltr">Version ${n.version} <span class="muted">· ${date}</span></h4><div dir="auto">${noteBody(n, true)}</div>`;
  }

  // Open before download, folded before installation. One frame for the whole update.
  function notesOf(s) {
    inside = !!window.document?.activeElement?.closest('#update-notes-text');
    const { version, releaseId } = s.candidate, ready = s.state === 'Ready to install';
    const key = `release-notes-${releaseId}${ready ? '-ready' : ''}`;
    const open = reading.key === key && reading.open !== undefined ? reading.open : !ready;
    const offered = { version, notes: s.releaseNotes, publishedAt: s.releasePublishedAt, truncated: s.releaseNotesTruncated };
    const list = [offered, ...(s.earlierReleases || [])];
    const multiple = list.length > 1;
    const title = multiple ? `Release notes for ${list.length} versions` : `Release notes for ${version}`;
    const cut = list.some((n) => n.truncated && n.notes?.endsWith(TRUNCATED));
    const hasText = multiple || !!offered.notes;
    return html`<details class="update-notes" data-detail="${key}" ${open && html`open`}>
        <summary>${title}</summary>
        ${hasText && html`<p class="muted">${s.checkCauseCode ? 'These notes are from the last successful check.' : 'The release source provided these notes.'} Archive verification does not cover them.</p>`}
        ${cut && !multiple && html`<p>Notes longer than 16 KiB end early here. <a href="https://github.com/${s.repository}/releases/tag/v${version}" target="_blank" rel="noopener noreferrer">Read all notes on GitHub</a></p>`}
        ${(s.releaseNotesIncomplete || (cut && multiple)) && html`<p>${s.releaseNotesIncomplete && 'Some earlier versions may be missing. '}${cut && multiple && 'Notes longer than 16 KiB end early here. '}<a href="https://github.com/${s.repository}/releases" target="_blank" rel="noopener noreferrer">View all releases on GitHub</a></p>`}
        ${hasText ? html`<h3 class="visually-hidden" id="update-notes-heading">${title}</h3>
          <div class="update-notes-text" id="update-notes-text" role="region" aria-labelledby="update-notes-heading" tabindex="0" dir="auto">${multiple ? list.map(versionNotes) : noteBody(offered, false)}</div>` : html`<p>No release notes were provided.</p>`}
      </details>`;
  }

  const published = (s) => real(s.releasePublishedAt) && html`Published ${when(s.releasePublishedAt)}`;

  /** Why there is no step to take, where one would be expected. */
  const whyNot = (s) => {
    if (s.hold?.active || s.state === 'Recovery required' || UNDER_WAY[s.state]) return '';
    if (!s.repository) return 'No release source is configured. An administrator chooses one under Settings → Server settings → Updates.';
    return may('manage') ? '' : roleReason('manage');
  };

  /** The steps that can be taken now. */
  function steps(s) {
    if (api.isSample() || !may('manage') || s.hold?.active || s.state === 'Recovery required' || UNDER_WAY[s.state]) return null;
    if (!Array.isArray(s.actions) || (!s.repository && !s.actions.includes('dismiss'))) return null;
    const offered = (action) => s.actions.includes(action);
    const data = s.candidate ? { version: s.candidate.version, release: s.candidate.releaseId } : {};
    const reload = s.state === 'Update complete' && !!loadedVersion && s.installedVersion !== loadedVersion;
    return html`<div class="actions" id="update-actions">
      ${reload && button('Reload console', { action: 'update-reload', tone: 'primary' })}
      ${offered('install') && !s.installBlocked && button('Review installation', { action: 'update-install', data, tone: 'primary' })}
      ${offered('prepare') && button('Download & verify', { action: 'update-prepare', data, tone: 'primary' })}
      ${offered('cancel') && button('Cancel prepared release', { action: 'update-cancel', data })}
      ${offered('dismiss') && button('Dismiss request', { action: 'update-dismiss', data: { request: s.requestId } })}
      ${s.repository && s.state !== 'Ready to install' && button(real(s.lastCheck) ? 'Check again' : 'Check for updates', {
        action: 'update-check',
        tone: s.state === 'Ready to check' ? 'primary' : '',
        allowed: offered('check'),
        reason: real(s.nextCheck) && s.checkCauseCode
          ? `The last check failed. See ${s.daily ? 'Next check' : 'Manual retry available'} in Technical details and update policy.`
          : 'A new check is currently unavailable.',
      })}
    </div>`;
  }

  const hero = ({ heading, tone, words, context, detail, acts }) => html`<div class="update-hero">
    <div>
      <h2 id="platform-update-heading">${heading}</h2>
      <div class="update-hero-status" id="update-state" role="status"><span class="update-dot ${tone}" aria-hidden="true"></span><strong>${words}</strong>${context.filter(Boolean).map((item) => html`<span class="muted">${item}</span>`)}</div>
      ${detail}
    </div>
    <div class="actions update-hero-actions"><button type="button" class="update-refresh" data-action="update-refresh">Refresh status</button>${acts}</div>
  </div>`;

  const stage = (state, name, note, extra = '') => html`<li class="is-${state}${extra}" ${state === 'current' && html`aria-current="step"`}><span class="track-icon" aria-hidden="true">${SYMBOL[state][1]}</span><span class="track-copy"><strong>${name}</strong><small>${note || SYMBOL[state][0]}</small></span></li>`;

  /**
   * The five stages. The updater does not report which step of an installation is running, so while it
   * installs, or needs recovery, the last three are one entry that says so.
   */
  function stages(s, cancelling, causeCode) {
    const checked = s.candidate || real(s.lastCheck) ? 1 : 0;
    // Download failures name their stage (STOPPED_AT). Other failures (a recovery that rolled back or was
    // aborted, a stuck hold) do not say how far the last three stages got, so they
    // show as one stopped entry, as Recovery required does.
    const unplaced = s.state === 'Update failed' && !STOPPED_AT[causeCode];
    const merged = s.state === 'Installing' ? 'current' : s.state === 'Recovery required' || unplaced ? 'stopped' : '';
    let done = checked;
    let at = -1;
    let kind = '';
    if (s.state === 'Update complete') done = STAGES.length;
    else if (s.state === 'Ready to install' || merged) done = 2;
    else if (s.state === 'Preparing' && !cancelling) [done, at, kind] = [1, 1, 'current'];
    else if (s.state === 'Update failed' && STOPPED_AT[causeCode]) [done, at, kind] = [STOPPED_AT[causeCode], STOPPED_AT[causeCode], 'stopped'];
    else if (s.checkCauseCode && !s.candidate) [done, at, kind] = [0, 0, 'stopped'];
    const shown = merged ? STAGES.slice(0, 2) : STAGES;
    return html`<ol class="track update-track" aria-label="Update progress">
      ${shown.map((name, i) => stage(i < done ? 'complete' : i === at ? kind : 'pending', name))}
      ${merged && stage(merged, 'Back up, install, restart & verify', `${SYMBOL[merged][0]}. The updater does not report which of these ${merged === 'current' ? 'is running' : 'it reached'}.`, ' is-span')}
    </ol>`;
  }

  /** The step in hand: what is happening or what is asked, and the cause where something went wrong. */
  function stepInHand(s, { cancelling, cause, checkCause }) {
    const why = whyNot(s);
    const noStep = why && s.state !== 'Ready to install' && html`<p class="muted" id="update-no-step">${why}</p>`;
    let heading = 'Release status';
    let body = may('manage')
      ? html`<p>Review the release notes before downloading. Installation is a separate step that you confirm.</p>`
      : html`<p>An administrator can review the release notes and prepare this version.</p>`;
    if (cancelling) [heading, body] = ['Discarding the prepared release', html`<p>${DISCARDING}</p>`];
    else if (s.state === 'Preparing') [heading, body] = ['Downloading and verifying the release', html`<p>${UNDER_WAY.Preparing}</p>`];
    else if (s.state === 'Installing') [heading, body] = ['Installing the prepared release', html`<p>${UNDER_WAY.Installing}</p>`];
    else if (s.state === 'Ready to install' && s.installBlocked) {
      const { reason, jobId } = s.installBlocked;
      heading = 'Waiting to install';
      body = html`<p id="update-no-step">${reason}</p>
        ${jobId && html`<p><a href="#jobs/${encodeURIComponent(jobId)}">Open the blocking job</a></p>`}
        <p class="muted">The download is ready. Choose Refresh status to check again. Installation still requires your approval.</p>`;
    }
    else if (s.state === 'Ready to install') {
      [heading, body] = s.actions?.includes('cancel') && !s.actions.includes('install') && !why && !s.causeCode
        ? ['Release source needs a new check', html`<p>Cancel this preparation and check the configured repository before installing.</p>`]
        : SIGNATURE_CAUSES[s.causeCode]
        ? ['Prepared release blocked', html`<p>Cancel this preparation before checking for another release.</p>`]
        : ['Ready for your approval', html`<p id="update-no-step">${PREPARED}</p>${why && html`<p class="muted">${why}</p>`}`];
    }
    else if (s.state === 'Update complete') {
      [heading, body] = ['Installation summary', html`<p>The updater reports that the new release is installed.</p>
        ${loadedVersion && s.installedVersion !== loadedVersion && html`<p class="muted">This page still runs the console of ${loadedVersion}. Reload it to use the new one.</p>`}
        <dl class="update-summary">
          <div><dt>Release</dt><dd>${s.installedVersion || 'Not reported'}</dd></div>
          <div><dt>Finished</dt><dd>${real(s.changedAt) ? when(s.changedAt) : 'Not reported'}</dd></div>
        </dl>`];
    } else if (s.state === 'Update failed') {
      [heading, body] = [STOPPED_AT[s.causeCode] ? `${STAGES[STOPPED_AT[s.causeCode]]} stopped` : 'Update failure', cause ? '' : html`<div id="update-unknown-failure">
        <p>The updater reports that the update did not finish, and gave no cause.</p>
        <p>Choose Refresh status to read it again. That only reads the status; it does not repeat the update. If no cause appears, read why it stopped as root on the server:</p>
        <pre class="update-command">journalctl -u vernimp-updater.service -u vernimp-update-backup.service -u vernimp-update-restore.service</pre>
      </div>`];
    } else if (s.state === 'Recovery required') {
      [heading, body] = ['Recovery required', html`<div id="update-recovery">
        <p><strong>The updater could not confirm a safe release.</strong> Keep the hold, both releases and the backup in place. Leave the service stopped.</p>
        <p>Run this check as root on the server. It can start the inspection helper without applying a recovery option.</p>
        <pre class="update-command">/opt/vernimp/vernimp-updater recover status</pre>
        <p>Match the release to its database backup and review the updater journal before choosing a recovery option. Refresh status here afterwards.</p>
      </div>`];
    }
    const running = UNDER_WAY[s.state] || s.hold?.active;
    return html`<section class="update-step" id="update-step" aria-labelledby="update-step-heading">
      <div>
        <h3 id="update-step-heading">${heading}</h3>
        ${body}
        ${noStep}
        ${cause && s.causeCode !== 'update_recovery_required' && V.causes.block(cause, { step: true, key: 'update-cause', here: '#settings/updates' })}
        ${checkCause && V.causes.block(checkCause, { step: false, key: 'update-check-cause' })}
      </div>
      ${s.hold?.active && html`<div class="update-connection is-live">
        <p id="update-hold-state"><strong>The hold is in place</strong>${real(s.hold.since) ? html` since ${when(s.hold.since)}` : ''}. The following work is paused.</p>
        <ul>${s.hold.effects.map((e) => html`<li>${e}</li>`)}</ul>
        <div id="update-local-warnings">${V.localWarnings(s.hold)}</div>
        ${V.heldWarningsButton()}
      </div>`}
      ${running && html`<div class="update-connection update-lost"><strong>Reconnecting to update status</strong>
        <p>A short gap is expected while the server restarts. The steps above show the last confirmed progress; the updater may still be working. This page keeps checking.</p></div>`}
    </section>`;
  }

  // Policy is separate from the release actions. A failed check can delay the next
  // check without preventing an administrator from replacing a rejected token.
  function policyReason(s) {
    if (api.isSample()) return 'Sample data is read-only.';
    if (V.app?.expired) return 'Sign in again to change the update policy.';
    if (!may('manage')) return roleReason('manage');
    if (typeof s?.policyRevision !== 'string' || !s.policyRevision || typeof s.daily !== 'boolean' || typeof s.tokenConfigured !== 'boolean' || typeof s.hold?.active !== 'boolean')
      return 'Update policy is unavailable. Refresh status.';
    if (s.state === 'Recovery required') return 'Finish recovery on the server first.';
    if (s.hold.active || UNDER_WAY[s.state]) return 'A platform update is in progress. Wait for it to finish.';
    if (s.state === 'Ready to install') return 'Install or cancel the prepared release first.';
    if (!s.repository) return 'Set the release source on the server before editing the update policy.';
    return '';
  }

  function policyButton(s) {
    const reason = policyReason(s);
    return button('Edit update policy…', { action: 'update-policy', allowed: !reason, reason });
  }

  // The server marks its public release source. Reads are anonymous there, so the
  // console offers no token and only lets an administrator remove one left from earlier.
  const publicSource = (s) => s?.publicSource === true;

  const sourceHelp = (s) => may('manage') && !api.isSample() && html`<details class="destination">
    <summary>${s.repository ? 'Change the release source' : 'Set a release source'}</summary>
    ${s.hold?.active || UNDER_WAY[s.state] || s.state === 'Recovery required' || s.state === 'Ready to install'
      ? html`<p>Finish recovery or complete the current update first. You can cancel a prepared release before installation.</p>`
      : html`<p>Choose the public VERNIMP releases under <a href="#settings/server/updates">Server settings</a>. A repository of your own can only be entered on the server, because updates run with full rights there: the administrator of the server runs <code class="break">/opt/vernimp/current/vernimp-installer reconfigure</code> as root and enters it as <code>owner/repository</code>.</p>
        <p>Leave publisher trust in place. Refresh status here and check the repository name. For a private source, review the release token in the update policy before checking for updates.</p>`}
  </details>`;

  const technical = (s) => html`<details class="update-technical" data-detail="update-technical">
    <summary>Technical details and update policy</summary>
    <dl class="update-facts">
      <div><dt>Release source</dt><dd>${s.repository ? html`<code>${s.repository}</code>` : 'None configured'}${publicSource(s) && s.repository && html` · public, read without a token`}</dd></div>
      ${publicSource(s)
        ? s.tokenConfigured === true && html`<div><dt>Stored token</dt><dd>Not used. Checks and downloads work without it. You can remove it in the update policy.</dd></div>`
        : html`<div><dt>Release token</dt><dd>${typeof s.tokenConfigured !== 'boolean' ? 'Not reported' : s.tokenSourceChanged ? 'Stored for another repository. Replace or remove the token before checking.' : s.tokenConfigured ? 'Stored, write-only' : 'None stored'}</dd></div>`}
      <div><dt>Installed version</dt><dd>${s.installedVersion || 'Not reported'}</dd></div>
      <div><dt>Last check</dt><dd>${real(s.lastCheck) ? when(s.lastCheck) : 'Never'}</dd></div>
      <div><dt>Next check</dt><dd>${s.daily && real(s.nextCheck) ? when(s.nextCheck) : 'Not scheduled'}</dd></div>
      ${!s.daily && s.checkCauseCode && real(s.nextCheck) && !s.actions?.includes('check') && html`<div><dt>Manual retry available</dt><dd>${when(s.nextCheck)}</dd></div>`}
      <div><dt>Checks every day</dt><dd>${typeof s.daily !== 'boolean' ? 'Not reported' : s.daily ? 'Yes' : 'No'}</dd></div>
      ${s.candidate && html`
        <div><dt>Release</dt><dd>${s.candidate.version} · ${kib(s.candidate.size)}</dd></div>
        <div><dt>Commit</dt><dd><code>${commit(s.candidate)}</code></dd></div>
        <div><dt>SHA-256</dt><dd><code>${s.candidate.digest}</code></dd></div>
        ${s.releaseVerification && html`<div><dt>Release verification</dt><dd>${s.releaseVerification.publisherFingerprint
          ? html`Signed by publisher <code>${s.releaseVerification.publisherFingerprint}</code>`
          : CHECKED_STATES.has(s.state)
            ? html`Not signed: no signing keys are configured on this server. Checked against GitHub's digest and the tag commit.`
            : html`Not signed: no signing keys are configured on this server. Download & verify checks GitHub's digest and the tag commit.`}</dd></div>`}`}
      ${s.requestId && html`<div><dt>Request</dt><dd><code>${s.requestId}</code></dd></div>`}
    </dl>
    ${s.repository && sourceHelp(s)}
    <div class="actions">${policyButton(s)}</div>
  </details>`;

  function layout(s, alerts) {
    const cancelling = s.state === 'Preparing' && s.cancellationPending === true;
    let [tone, words] = cancelling ? ['info', 'Cancelling'] : STATE[s.state] || ['neutral', s.state];
    if (!cancelling && s.state === 'Ready to install' && SIGNATURE_CAUSES[s.causeCode]) [tone, words] = ['warning', 'Prepared release blocked'];
    if (!cancelling && s.state === 'Ready to install' && s.causeCode === DEVELOPMENT_TRUST) [tone, words] = ['warning', 'Prepared release blocked'];
    if (!cancelling && s.state === 'Ready to install' && s.installBlocked) [tone, words] = ['warning', 'Waiting to install'];
    const recovery = s.state === 'Recovery required';
    const unconfirmed = s.state === 'Request unconfirmed';
    const installedOutside = s.state === 'Installed outside the console';
    const cause = unconfirmed ? null : causeOf(s.causeCode, alerts, recovery || s.state === 'Update failed' ? 'error' : 'warning');
    const checkCause = causeOf(s.checkCauseCode, alerts, 'warning');
    const target = s.candidate?.version;
    const available = s.state === 'Update available' && !s.hold?.active;
    const notes = may('manage') && target && (available || s.state === 'Ready to install' || s.actions?.includes('prepare')) && notesOf(s);
    const heading = !s.installedVersion ? 'VERNIMP'
      : target && target !== s.installedVersion
        ? html`VERNIMP ${s.installedVersion} <span class="update-arrow" aria-hidden="true">→</span><span class="visually-hidden"> to </span> ${target}`
        : `VERNIMP ${s.installedVersion}`;
    let checked = real(s.lastCheck) ? html`Checked ${when(s.lastCheck)}` : 'Not checked yet';
    // A finished update is news only to the page that still runs the previous console (it offers the reload).
    // Anyone else sees the installed release as current: the last check found nothing newer than it.
    const settled = s.state === 'Update complete' && s.installedVersion === (target || s.installedVersion)
      && !(loadedVersion && s.installedVersion !== loadedVersion);
    const idle = !s.hold?.active && (['Ready to check', 'Up to date'].includes(s.state) || settled);

    if (!s.hold?.active && (unconfirmed || installedOutside)) {
      const observedAt = real(s.changedAt);
      const context = installedOutside
        ? [s.observedVersion && s.observedVersion !== s.installedVersion && `Version ${s.observedVersion}`, observedAt && html`Detected ${when(observedAt)}`]
        : [];
      const detail = unconfirmed
        ? html`<p class="update-meta">No result was found for this request. The installed version is ${s.installedVersion || 'unknown'}. Have the server administrator check the clock and updater journal. Dismiss the request only after confirming the updater has stopped.</p>`
        : '';
      return html`<section class="panel panel-flush update-panel" aria-labelledby="platform-update-heading">
        ${hero({ heading, tone, words, context, detail: [detail, notes], acts: steps(s) })}
        ${checkCause && html`<div class="update-causes">${V.causes.block(checkCause, { step: false, key: 'update-check-cause' })}</div>`}
      </section>`;
    }

    if (idle) {
      if (settled) {
        [tone, words] = STATE['Up to date'];
        if (real(s.changedAt)) checked = [checked, html`Updated to ${s.installedVersion} ${when(s.changedAt)}`];
      }
      if (s.checkCauseCode === DEVELOPMENT_TRUST) [tone, words] = ['neutral', 'Managed updates unavailable'];
      else if (checkCause) [tone, words] = ['warning', 'Could not check for updates'];
      const why = whyNot(s);
      return html`<section class="panel panel-flush update-panel" aria-labelledby="platform-update-heading">
          ${hero({ heading, tone, words, context: [checked, 'Stable releases'].flat(), acts: steps(s), detail: why && html`<p class="muted update-meta" id="update-no-step">${why}</p>` })}
          ${(cause || checkCause) && html`<div class="update-causes">
            ${cause && V.causes.block(cause, { step: true, key: 'update-cause', here: '#settings/updates' })}
            ${checkCause && V.causes.block(checkCause, { step: false, key: 'update-check-cause' })}</div>`}
        </section>
        <section class="panel update-guide" aria-labelledby="platform-update-guide-heading">
          <h3 id="platform-update-guide-heading">When an update is available</h3>
          <ol>${GUIDE.map(([name, text], i) => html`<li><span class="update-guide-number" aria-hidden="true">${i + 1}</span><div><strong>${name}</strong><p>${text}</p></div></li>`)}</ol>
        </section>`;
    }

    const acts = steps(s);
    return html`<section class="panel panel-flush update-panel" aria-labelledby="platform-update-heading">
      ${available
        ? hero({ heading, tone, words, context: [target && published(s), s.candidate && kib(s.candidate.size), checked], detail: notes, acts })
        : html`<div class="update-overview">
          <div><h2 id="platform-update-heading">${heading}</h2>
            <p class="update-meta">${s.candidate ? html`${published(s) && html`${published(s)} · `}${kib(s.candidate.size)} · commit <code>${commit(s.candidate)}</code>` : 'Platform software and console'}</p></div>
          <p class="update-status"><span id="update-state" role="status">${chip(tone, words)}</span>${real(s.changedAt) && html`<span>Last activity ${when(s.changedAt)}</span>`}</p>
        </div>`}
      ${stages(s, cancelling, s.causeCode)}
      ${stepInHand(s, { cancelling, cause, checkCause })}
      ${!available && notes}
      ${!available && html`<div class="update-footer">
        ${(UNDER_WAY[s.state] || s.hold?.active) && html`<span class="update-working">Status refreshes automatically</span>`}
        <div class="actions"><button type="button" data-action="update-refresh">Refresh status</button>${acts}</div>
      </div>`}
    </section>`;
  }

  const selection = (el) => ({ version: el.dataset.version, releaseId: Number(el.dataset.release) });

  /** A step that changes nothing that is running: sent at once, and the page reads what came of it. */
  async function take(el, name, body, done) {
    el.disabled = true;
    try {
      await api.call(name, { body });
      toast(done);
    } catch (error) {
      toast(V.forms.explain(error), { tone: 'error' });
    }
    await V.app.reload();
    el.disabled = false;
  }
  V.actions.register('update-refresh', () => V.app.reload());
  V.actions.register('update-reload', () => location.reload());
  V.actions.register('update-check', (el) => take(el, 'updatesCheck', undefined, 'Checked for a new release.'));
  V.actions.register('update-dismiss', (el) => take(el, 'updatesCancel', { requestId: el.dataset.request }, 'Update request dismissed.'));
  V.actions.register('update-prepare', (el) => {
    return take(el, 'updatesPrepare', selection(el), `The updater was asked to prepare ${el.dataset.version}.`);
  });

  V.actions.register('update-cancel', (el) => {
    return take(el, 'updatesCancel', selection(el), `The updater was asked to discard the prepared ${el.dataset.version}.`);
  });

  V.actions.register('update-install', async (el) => {
    const change = selection(el);
    await V.confirm.dialog({
      heading: `Install version ${change.version}`,
      body: html`<p id="install-effects">The updater stops the server, backs up its database and starts version ${change.version}. The console, renewals and deliveries pause during the restart.</p>
        <p>If startup fails, the updater tries to restore the previous release and database. If you see <strong>Recovery required</strong>, keep both releases and the backup and check the updater journal on the server.</p>`,
      confirm: `Install ${change.version}`,
      passwordLabel: V.app.session?.user?.source === 'ldap' ? 'Your LDAP password' : 'Your VERNIMP password',
      confirmSignIn: true,
      action: 'update.install',
      passwordAs: 'password',
      route: 'reauthInstall',
      change,
      send: (proof) => api.call('updatesInstall', { body: { ...change, ...proof } }),
      done: () => {
        toast(`The updater was asked to install ${change.version}.`);
        V.app.reload();
      },
    });
  });

  const tokenProblem = (value) => typeof value === 'string' && /^[A-Za-z0-9_]{1,512}$/.test(value)
    ? '' : 'Use 1 to 512 letters, digits or underscores, without spaces.';
  const removalProblem = (confirmed) => confirmed ? '' : 'Confirm the impact of removing the stored token.';

  // Don't echo server text for a credential write or suggest a blind retry.
  function policyFailure(error) {
    if (error.status === 401) return 'Sign in again to change the update policy.';
    if (error.status === 403) return 'Reload the console and sign in again as an administrator before changing the policy.';
    if (error.updateHold) return 'A platform update is running. Wait for it to finish.';
    if (error.status === 409) return 'Close the editor and review the current policy. If the server is in restore quarantine, complete recovery before saving.';
    if (error.status === 429) return 'Too many requests. Wait before trying again.';
    if (error.unreachable || error.status < 400 || error.status >= 500) return 'The outcome is unknown. Close this editor and refresh status before trying again.';
    return 'The server declined this change. Check the update policy and try again.';
  }

  V.actions.register('update-policy', () => {
    const status = V.current.data?.status;
    if (policyReason(status)) return;
    const { daily, tokenConfigured, repository, policyRevision } = status;
    const isPublic = publicSource(status);
    const root = ui.openEditor('Platform update policy', { owner: null });
    if (isPublic) return publicPolicyEditor(root, status);
    V.forms.mount($('#form-host', root), {
      id: 'update-policy', labelledBy: 'modal-title', submit: 'Save policy',
      onCancel: () => ui.requestModalClose(),
      clearSecrets: true, redrawOn: ['tokenAction'], discardSecretsOn: ['tokenAction'],
      fields: ({ tokenAction }) => [
        { name: 'daily', type: 'checkbox', label: 'Check for updates daily', value: daily,
          hint: html`Releases come from <code>${repository}</code>. You choose when to install.` },
        { name: 'tokenAction', type: 'radio', label: 'Release token', required: true, flag: false, value: 'keep',
          options: [
            { value: 'keep', label: tokenConfigured ? 'Keep stored token' : 'Use no token' },
            { value: 'replace', label: tokenConfigured ? 'Replace token' : 'Add token' },
            ...(tokenConfigured ? [{ value: 'remove', label: 'Remove token' }] : []),
          ] },
        ...(tokenAction === 'replace' ? [{
          name: 'token', label: 'New release token', type: 'secret', required: true, validate: tokenProblem,
          hint: 'Use a fine-grained GitHub token with read-only Contents access to this repository. Saved tokens cannot be read back.',
        }] : []),
        ...(tokenAction === 'remove' && tokenConfigured ? [{
          name: 'confirmRemoval', type: 'checkbox', required: true, derivedValue: true, value: false, validate: removalProblem,
          label: 'I understand that without a token, checks and downloads will fail if this repository is private.',
        }] : []),
      ],
      onChange({ tokenAction }, name) {
        if (name === 'tokenAction')
          $('#update-policy-submit', root).textContent = tokenAction === 'remove' ? 'Remove token and save policy' : 'Save policy';
      },
      async onSubmit(values) {
        const body = { daily: values.daily, policyRevision };
        if (values.tokenAction === 'replace') {
          body.token = values.token;
          values.token = '';
          $('#update-policy-token', root).value = '';
          const problem = tokenProblem(body.token);
          if (problem) throw new api.ApiError(problem);
        } else if (values.tokenAction === 'remove') {
          const problem = removalProblem(tokenConfigured && values.confirmRemoval);
          if (problem) throw new api.ApiError(problem);
          body.token = '';
        }
        const current = V.current.data?.status;
        const reason = policyReason(current);
        if (reason) throw new api.ApiError(reason);
        if (current.policyRevision !== policyRevision || current.repository !== repository || current.daily !== daily || current.tokenConfigured !== tokenConfigured || publicSource(current))
          throw new api.ApiError('The update policy changed. Close this editor and refresh status.');
        try {
          const saved = await api.call('setUpdatePolicy', { body });
          const stored = values.tokenAction === 'keep' ? tokenConfigured : values.tokenAction === 'replace';
          if (saved?.daily !== body.daily || saved.tokenConfigured !== stored) throw new api.ApiError('Unconfirmed policy');
          return saved;
        } catch (error) {
          throw new api.ApiError(policyFailure(error) + (values.tokenAction === 'replace' ? ' The token field was cleared.' : ''));
        } finally {
          delete body.token;
        }
      },
      onSuccess(_, values) {
        if (!root.isConnected) return;
        closeModal();
        toast(values.tokenAction === 'replace' ? 'Update policy saved. Check for updates to verify access.' : 'Update policy saved.');
        V.app.reload();
      },
    });
    ui.focusEditor(root);
  });

  // Public source: daily checks, and removal of a leftover token. No token entry.
  function publicPolicyEditor(root, status) {
    const { daily, tokenConfigured, repository, policyRevision } = status;
    const label = (remove) => remove ? 'Remove token and save policy' : 'Save policy';
    V.forms.mount($('#form-host', root), {
      id: 'update-policy', labelledBy: 'modal-title', submit: 'Save policy',
      onCancel: () => ui.requestModalClose(),
      fields: () => [
        { name: 'daily', type: 'checkbox', label: 'Check for updates daily', value: daily,
          hint: html`Releases come from the public repository <code>${repository}</code>. No token is needed. You choose when to install.` },
        ...(tokenConfigured ? [{
          name: 'removeToken', type: 'checkbox', label: 'Remove the stored token', value: false,
          hint: 'A token from an earlier setup is still stored. Public releases are read without it, so checks and downloads work either way. A removed token cannot be restored.',
        }] : []),
      ],
      onChange({ removeToken }, name) {
        if (name === 'removeToken') $('#update-policy-submit', root).textContent = label(removeToken === true);
      },
      async onSubmit(values) {
        // The API keeps a token when it is omitted and removes it for an empty string.
        // This source never takes a new one.
        if ('token' in values || (values.tokenAction ?? 'keep') !== 'keep' || (values.removeToken === true && !tokenConfigured))
          throw new api.ApiError('This release source is public. Only removing a stored token is possible.');
        const remove = values.removeToken === true;
        const body = { daily: values.daily, policyRevision, ...(remove ? { token: '' } : {}) };
        const current = V.current.data?.status;
        const reason = policyReason(current);
        if (reason) throw new api.ApiError(reason);
        if (current.policyRevision !== policyRevision || current.repository !== repository || current.daily !== daily
          || current.tokenConfigured !== tokenConfigured || !publicSource(current))
          throw new api.ApiError('The update policy changed. Close this editor and refresh status.');
        try {
          const saved = await api.call('setUpdatePolicy', { body });
          if (saved?.daily !== body.daily || saved.tokenConfigured !== (tokenConfigured && !remove)) throw new api.ApiError('Unconfirmed policy');
          return saved;
        } catch (error) {
          throw new api.ApiError(policyFailure(error));
        }
      },
      onSuccess(_, values) {
        if (!root.isConnected) return;
        closeModal();
        toast(values.removeToken === true ? 'Update policy saved. The stored token was removed.' : 'Update policy saved.');
        V.app.reload();
      },
    });
    ui.focusEditor(root);
  }

  const PRODUCTION_POLICY = { automatic: 'Automatic', manual: 'Manual', off: 'Off' };
  const SLOT_STATE = { leased: 'Waiting for download', downloaded: 'Trial in progress', unknown: 'Outcome unknown' };

  function productionAgentPanel(rollout) {
    const slots = rollout.slots;
    const count = new Set(slots.map((slot) => slot.host_id)).size;
    return panel('Production agent updates', html`
      <dl class="definition">
        <div><dt>Default policy</dt><dd>${PRODUCTION_POLICY[rollout.default]}</dd></div>
        <div><dt>Concurrent production updates</dt><dd>${rollout.parallel_limit}<small role="status">${count} in flight${count > rollout.parallel_limit ? ', above the limit' : ''}</small></dd></div>
        ${rollout.last_change && html`<div><dt>Policy last changed</dt><dd>${rollout.last_change.source === 'restore' ? 'Backup restore' : 'Console'}<small>${when(rollout.last_change.at)}</small></dd></div>`}
      </dl>
      ${count > 0 && html`<h3>Production update slots</h3>${table(['Computer', fit('Version'), 'State', fit('Since'), fit('Action')], slots.map((s) => [
        html`<a href="#hosts/${encodeURIComponent(s.host_id)}">${s.hostname}</a>`,
        html`<code class="break" title="${s.update_id}">${s.version}</code>`, SLOT_STATE[s.state], when(s.since),
        s.state === 'unknown' ? button('Release slot…', { action: 'release-production-agent-slot',
          data: { id: s.update_id }, allowed: may('manage'), reason: roleReason('manage') }) : '',
      ]), 'Production update slots')}`}
      ${rollout.halted.length > 0 && html`<h3>Halted releases</h3><ul class="approval-objects">
        ${rollout.halted.map((r) => html`<li>
          <strong>Version ${r.version}</strong><small>SHA-256 <code class="break">${r.sha256}</code></small>
          <small>${when(r.halted_at)} · <a href="#hosts/${encodeURIComponent(r.host_id)}">Computer that rolled back</a>${r.backfilled ? ' · From an earlier rollback' : ''}</small>
          ${button('Clear halt…', { action: 'clear-production-agent-halt', data: { version: r.version, sha256: r.sha256 }, allowed: may('manage'), reason: roleReason('manage') })}
        </li>`)}
      </ul>`}`, {
      actions: button('Change production update policy…', { action: 'production-agent-policy', allowed: may('manage'), reason: roleReason('manage') }),
    });
  }

  V.actions.register('production-agent-policy', () => {
    const policy = V.current.data?.agentRollout;
    if (!policy) return;
    const root = openModal(html`<h2 id="modal-title">Production agent update policy</h2><div id="production-agent-form"></div>`);
    V.forms.mount($('#production-agent-form', root), {
      id: 'production-agent-policy', labelledBy: 'modal-title',
      submit: 'Save policy',
      fields: [
        { name: 'default', label: 'Default for production computers', type: 'select', required: true, noPlaceholder: true, value: policy.default,
          options: Object.entries(PRODUCTION_POLICY).map(([value, label]) => ({ value, label })),
          hint: 'Applies to computers using the server default. Manual cancels waiting automatic updates. Off cancels all offers still waiting to download.' },
        { name: 'parallel_limit', label: 'Maximum concurrent production updates', type: 'number', required: true, min: 1, value: policy.parallel_limit },
      ],
      onSubmit: ({ default: mode, parallel_limit }) => api.call('setProductionAgentUpdates', { body: { default: mode, parallel_limit: Number(parallel_limit) } }),
      onSuccess() { closeModal(); toast('Production agent update policy saved.'); V.app.reload(); },
    });
    ui.focusEditor(root);
  });

  V.actions.register('release-production-agent-slot', (el) => {
    const { id } = el.dataset;
    const slot = V.current.data?.agentRollout?.slots.find((item) => item.update_id === id);
    if (!slot) return;
    const root = openModal(html`<h2 id="modal-title">Release the update slot for ${slot.hostname}</h2>
      <p>The trial will remain unresolved. Another host may start updating after you release this slot.</p><div id="production-slot-form"></div>`);
    V.forms.mount($('#production-slot-form', root), {
      id: 'production-slot-release', labelledBy: 'modal-title',
      submit: 'Release slot',
      fields: [{ name: 'reason', label: 'Reason', type: 'text', required: true,
        validate: (reason) => Array.from(reason.trim()).length > 512 ? 'Use 512 characters or fewer.' : '' }],
      onSubmit: ({ reason }) => api.call('releaseProductionAgentSlot', { body: { update_id: id, reason } }),
      onSuccess() { closeModal(); toast('Production agent update slot released.'); V.app.reload(); },
    });
    ui.focusEditor(root);
  });

  V.actions.register('clear-production-agent-halt', (el) => {
    const { version, sha256 } = el.dataset;
    V.approvals.perform({
      heading: `Clear the rollout halt for ${version}`, confirm: 'Clear halt', hasKey: false,
      body: html`<p>Production computers can receive this exact release again under their update policy.</p><p>SHA-256 <code class="break">${sha256}</code></p>`,
      request: () => ['clearProductionAgentUpdateHalt', { body: { version, sha256 } }],
      done: 'Production agent rollout halt cleared.', after: () => V.app.reload(),
    });
  });

  V.views['settings-updates'] = {
    section: 'settings', title: () => ui.inTenant() ? 'Agent updates' : 'Platform updates',
    async load() {
      // A tenant decides about the agents of its hosts. Console releases are installed on the server.
      if (ui.inTenant()) return { tenant: true, agentRollout: await api.call('productionAgentUpdates').catch((error) => {
        if (error.status === 404) return null;
        throw error;
      }) };
      const status = await api.call('updates');
      if (status.hold?.active) return { status, alerts: [], agentRollout: null };
      const [{ alerts }, agentRollout] = await Promise.all([
        api.call('alerts').catch(() => ({ alerts: [] })),
        api.call('productionAgentUpdates').catch(() => null),
      ]);
      return { status, alerts, agentRollout };
    },
    busy: ({ status }) => status?.hold?.active || ['Preparing', 'Installing'].includes(status?.state),
    bind(main, { status }) {
      const notes = $('.update-notes', main), text = $('.update-notes-text', main);
      if (!notes) return;
      const key = notes.dataset.detail;
      if (reading.key !== key) reading = { key };
      $('summary', notes).addEventListener('click', () => { reading.open = !notes.open; });
      if (!text) return;
      const contents = JSON.stringify([status.releaseNotes, status.releaseNotesTruncated, status.releasePublishedAt, status.earlierReleases]);
      if (reading.notes !== contents) {
        Object.assign(reading, { notes: contents, top: 0 });
        // A link of the notes before can be gone, or anywhere in these. The focus begins with them, where it can be seen.
        if (inside) text.focus({ preventScroll: true });
      }
      text.scrollTop = reading.top;
      text.addEventListener('scroll', () => { reading.top = text.scrollTop; }, { passive: true });
    },
    render({ status: s, alerts, agentRollout, tenant }) {
      if (tenant) return html`${V.settingsTitle('updates', 'Decide when production computers take a new agent. Console releases are installed on the server.')}
        ${agentRollout ? productionAgentPanel(agentRollout) : V.ui.empty('No agent listener', 'A platform administrator turns it on under Server settings before computers can enroll.')}`;
      // The version at page load, not at the first visit here: this page may be opened only after the update.
      if (!loadedVersion) loadedVersion = V.app?.pageVersion || s.installedVersion;
      const open = alerts.filter((a) => a.state === 'open' && /^update_/.test(a.condition));
      return html`${V.settingsTitle('updates', 'Keep VERNIMP current. You choose when to install.')}
        <div class="update-workspace">
          ${s.developmentTrust && s.checkCauseCode !== DEVELOPMENT_TRUST && s.causeCode !== DEVELOPMENT_TRUST &&
            html`<p class="notice">This server trusts development builds.</p>`}
          ${layout(s, alerts)}
          ${!s.repository && !s.hold?.active && s.state !== 'Recovery required' && sourceHelp(s)}
          ${technical(s)}
          ${agentRollout && productionAgentPanel(agentRollout)}
          ${open.length > 0 && panel('Open update alerts', html`${V.alertList(open, [], {})}`, { count: open.length, flush: true })}
        </div>`;
    },
  };
})();
