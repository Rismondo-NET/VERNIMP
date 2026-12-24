(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain, serverSummary } = V.causes;
  const checkUpload = 'Retry delivery reads the system again. An administrator can open the delivery and check the upload before confirming that it was not applied.';

  register({
    delivery_review_changed: { ...plain('alert', 'the destinations changed after review',
      'Nothing was written. Review the current places before planning another delivery.', '#certificates', 'Open certificates'), retry: false },
    served_changed_outside: { ...plain('swap', 'the selection was changed outside VERNIMP',
      'Open the system and check what the system serves. Choose Deliver again to replace it.'), retry: false },
    binding_review_changed: { ...plain('alert', 'the places changed after review',
      'Nothing was written. Check LDAPS again and review all destinations before resuming delivery.', '#consumers', 'Open Systems'), retry: false },
    binding_endpoint_changed: plain('swap', 'the published address is not what was expected', 'Nothing was written. Check the application and its published address.'),
    binding_upload_not_observed: plain('alert', 'the upload was not observed', 'The configured certificate must be read before another upload. Retry reads it first.', undefined),
    binding_prior_upload_unresolved: {
      icon: 'alert',
      short: 'the earlier certificate upload is unconfirmed',
      step: (c) => {
        const job = c.evidence?.job;
        const text = c.evidence?.recoveryChecking
          ? 'Scheduled delivery checks again after read-back. If you started delivery yourself, try again when the earlier upload is settled.'
          : 'Open the earlier job and choose Retry job to read the selected certificate again.';
        return job ? { text, want: 'link', href: '#jobs/' + encodeURIComponent(job), label: 'Open the earlier job' } : { text };
      },
    },
    binding_ldaps_host_mismatch: { ...plain('devices', 'the LDAPS place names another domain controller',
      'Remove this place, then add LDAPS on the intended domain controller. Nothing was sent to the computer.', '#consumers', 'Open Systems'), retry: false },
    binding_ldaps_host_name_unknown: { ...plain('devices', 'the computer has no full DNS name to confirm the domain controller',
      'Set up the agent again so that the domain controller joins with its full DNS name. Then add LDAPS there. Nothing was sent to the computer.', '#hosts', 'Open Agents'), retry: false },
    binding_ldaps_certificate_name_missing: { ...plain('certificate', 'the certificate lacks the domain controller’s exact DNS name',
      'Add the exact domain controller name to the certificate, or remove this place and choose a certificate that has it. A wildcard name alone is not enough.'), retry: false },
    binding_upload_confirmed_incomplete: plain('alert', 'the earlier delivery is incomplete', 'Preview a new delivery to select the certificate on the intended bindings.'),
    change_observed_incomplete: serverSummary,
    verification_propagation_pending: { waits: true, ...plain('clock', 'the address has not served the new certificate yet', 'Nothing to do yet: VERNIMP keeps looking until the deadline in the facts.') },
    delivery_outcome_unknown: {
      icon: 'alert',
      short: 'the change’s outcome is unknown',
      step: (c) => ({ text: c.evidence?.canConfirmUploadNotApplied
        ? checkUpload
        : 'Retry delivery reads the system before making another change. An administrator can choose Roll back delivery if the delivery offers it.', want: 'retry' }),
    },
    rollback_outcome_unknown: plain('alert', 'the restore is still unconfirmed',
      'Retry the rollback job to read the selected certificate before retrying this delivery.',
      (c) => c.evidence?.jobId ? '#jobs/' + encodeURIComponent(c.evidence.jobId) : '#jobs', 'Open rollback job'),
    rollback_previous_not_retained: plain('alert', 'the previous certificate was not kept', 'VERNIMP cannot undo this delivery. Check by hand what each application serves and restore the previous certificate and key where needed.'),
    lossy_rollback_acknowledgement_required: {
      icon: 'alert', retry: false, short: 'the certificate used now cannot be brought back',
      step: (c) => c.evidence?.consumerId && c.evidence.binding && V.ui.may('deploy') && !V.api?.isSample?.() ? {
        direct: true, text: 'Agree to replace it. The delivery then starts.', want: 'link', href: `#consumers/${encodeURIComponent(c.evidence.consumerId)}?binding=${encodeURIComponent(c.evidence.binding)}`,
        label: 'Review and deliver…', action: 'deliver', data: { consumer: c.evidence.consumerId, binding: c.evidence.binding },
      } : { text: 'It is delivered when an administrator agrees to replace it.' },
    },
    service_apply_unknown: {
      icon: 'alert',
      waits: true,
      short: 'certificate activation could not be confirmed',
      step: (c) => ({ text: c.evidence?.observeOnly
        ? ['Use Check again to read the selected and served certificates.', c.evidence.observeNote].filter(Boolean).join(' ')
        : 'Check the target. Confirm the restart if it completed or authorize another restart.' }),
    },
    service_apply_not_activated: { ...plain('alert', 'certificate activation did not take effect', 'Roll back or preview a new delivery.'), retry: false },
    service_apply_wait_stopped: { ...plain('alert', 'stopped waiting for certificate activation', 'Roll back or preview a new delivery.'), retry: false },
    service_apply_blocked: {
      icon: 'pause',
      short: 'another job is waiting for its service restart',
      step: (c) => {
        const job = c.evidence?.jobId;
        return {
          text: 'Resolve the restart in the other job, then retry.', want: 'link',
          href: job ? '#jobs/' + encodeURIComponent(job) : '#jobs', label: job ? 'Open the blocking job' : 'Open jobs',
        };
      },
    },
    binding_read_back_only: plain('info', 'this place can only be read back over the API', 'Remove the addresses for the live check from the place.'),
    binding_needs_own_consumer: plain('info', 'this service needs a group of its own', 'Add another group for this computer and create the place there. Deliveries to the other services then continue while the agent holds a change of this one.'),
    rollback_version_key_unavailable: plain('key', 'the matching private key is not kept', 'Nothing was uploaded. Issue the certificate again, or deliver a version whose key is kept.'),
    version_key_unavailable: plain('key', 'the matching private key is not kept', 'Nothing was uploaded. Issue the certificate again, or deliver a version whose key is kept.'),
    binding_endpoint_required: plain('alert', 'this place needs an address', 'Keep at least one address for this place, so that what it serves can be verified.'),
    binding_has_no_endpoint: plain('alert', 'the place has no address to check', 'Add an address to the place if what it serves should be verified; without one it ends at bound.'),
    binding_not_delivered: plain('alert', 'nothing has been delivered to this place yet', 'Deliver the certificate first, then check it live.'),
    binding_not_bound: plain('alert', 'the delivery to this place is not settled', 'Finish the delivery (retry or roll back), then check it live again.'),
    binding_endpoints_changed: plain('swap', 'the addresses changed during the check', 'Check live again.'),
    delivery_needs_attention: plain('alert', 'the delivery still needs attention', 'Open the delivery and retry or roll it back; the probe only recorded what is served.'),
    binding_upload_replaced_afterwards: serverSummary,
    binding_chain_unconfirmed: {
      ...serverSummary,
      step: () => ({ text: 'Check that the system is reachable and accepts changes, then retry the delivery. It reads the chain first and sends the same certificate once more only if the system shows that the chain is still incomplete.', want: 'retry' }),
    },
    binding_upload_read_back_pending: {
      ...serverSummary,
      step: (c) => c.evidence?.canConfirmUploadNotApplied
        ? { text: checkUpload, want: 'retry' }
        : { text: 'Retry the delivery to read the selected certificate again.', want: 'retry' },
    },
  });
})();
