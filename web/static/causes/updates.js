(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain, serverSummary } = V.causes;
  const updatesHref = '#settings/updates';
  const ROOT_RECOVER = 'Recovery is a command on the server, not something this console can do: as root, run vernimp-updater recover status.';

  register({
    update_check_failed: plain('unreachable', 'the platform could not check for an update', 'Check Platform updates for the next retry. If daily checks are off, retry manually.', updatesHref, 'Open updates'),
    update_check_rate_limited: plain('clock', 'GitHub asked to be called less often', 'Wait until the recorded time before checking again. If daily checks are off, retry manually.', updatesHref, 'Open updates'),
    update_signature_invalid: serverSummary,
    update_trust_unavailable: serverSummary,
    update_development_trust: { ...serverSummary, icon: 'note' },
    update_request_unconfirmed: plain('alert', 'the root updater has not confirmed the request', 'Inspect the updater unit on the server before repeating the request.', updatesHref, 'Open updates'),
    update_prepare_failed: plain('refused', 'the updater could not obtain a matching release', 'Nothing was installed. Check and prepare the release again.', updatesHref, 'Open updates'),
    update_prepare_interrupted: plain('pause', 'the updater stopped while preparing', 'Check and prepare the release again.', updatesHref, 'Open updates'),
    update_drain_failed: plain('clock', 'the daemon did not reach a safe step in time', 'Nothing was installed. Try the update again when no work is running.', updatesHref, 'Open updates'),
    update_backup_failed: plain('alert', 'the pre-update backup could not be confirmed', 'Nothing was installed. Check the updater unit and the backup directory.', updatesHref, 'Open updates'),
    update_readiness_failed: plain('undo', 'the new release did not become ready', 'The previous release was restored. Read the updater’s log before trying again.', updatesHref, 'Open updates'),
    update_recovery_required: plain('alert', 'the updater could not confirm the rollback', ROOT_RECOVER, updatesHref, 'Open updates'),
    update_forward_retrying: plain('alert', 'a step after the switch keeps failing', 'The updater retries it and keeps renewals, deliveries and worker requests stopped until it works. Inspect the updater unit.', updatesHref, 'Open updates'),
    update_switch_failed: plain('undo', 'the updater could not switch to the new release', 'Nothing of the new version ran: the previous release was kept.', updatesHref, 'Open updates'),
    update_recovery_resolved: plain('undo', 'an operator ended an update that needed recovery', 'The previous release was restored from the pre-update backup. Nothing more to do here.', updatesHref, 'Open updates'),
    update_recovery_aborted: plain('undo', 'an operator ended a failed update', 'The new release had never started: the previous release runs again on the untouched database, and the update counts as failed.', updatesHref, 'Open updates'),
    update_hold_stuck: plain('pause', 'the update hold has lasted more than an hour', 'Renewals, deliveries and worker requests stay stopped. Inspect the updater unit and follow the update runbook on the server.', updatesHref, 'Open updates'),
    update_failed: serverSummary,
  });
})();
