(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain, serverSummary } = V.causes;
  const checkUpload = 'Retry delivery reads the system again. An administrator can open the delivery and check the upload before confirming that it was not applied.';

  register({
    delivery_review_changed: { ...plain('alert', 'the destinations changed after review',
      'Nothing was written. Review the current bindings before planning another delivery.', '#certificates', 'Open certificates'), retry: false },
    binding_review_changed: { ...plain('alert', 'the bindings changed after review',
      'Nothing was written. Check LDAPS again and review all destinations before resuming delivery.', '#consumers', 'Open consumers'), retry: false },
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
    binding_ldaps_host_mismatch: { ...plain('devices', 'the LDAPS binding names another domain controller',
      'Remove this binding, then add LDAPS on the consumer of the intended domain controller. Nothing was sent to the host.', '#consumers', 'Open consumers'), retry: false },
    binding_ldaps_host_name_unknown: { ...plain('devices', 'the host has no full DNS name to confirm the domain controller',
      'Enroll the domain controller with its full DNS name, then add LDAPS on its consumer. Nothing was sent to the host.', '#hosts', 'Open hosts'), retry: false },
    binding_ldaps_certificate_name_missing: { ...plain('certificate', 'the certificate lacks the domain controller’s exact DNS name',
      'Add the exact domain controller name to the certificate, or remove this binding and choose a certificate that has it. A wildcard name alone is not enough.'), retry: false },
    binding_upload_confirmed_incomplete: plain('alert', 'the earlier delivery is incomplete', 'Preview a new delivery to select the certificate on the intended bindings.'),
    change_observed_incomplete: serverSummary,
    verification_propagation_pending: plain('clock', 'the endpoint has not served the new certificate yet', 'Nothing to do yet: VERNIMP keeps looking until the deadline in the facts.'),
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
    lossy_rollback_acknowledgement_required: plain('alert', 'rollback acknowledgement is required', 'Preview a new delivery and acknowledge what rollback can recover for each affected binding.'),
    service_apply_unknown: {
      icon: 'alert',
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
    binding_read_back_only: plain('info', 'the binding supports API read-back only', 'Remove TLS probe endpoints from the binding.'),
    binding_needs_own_consumer: plain('info', 'SQL Server needs a consumer of its own', 'Add another consumer for this host and create the binding there. Deliveries to the other services then continue while SQL Server holds a change.'),
    rollback_version_key_unavailable: plain('key', 'the matching private key is not kept', 'Nothing was uploaded. Issue the certificate again, or deliver a version whose key is kept.'),
    version_key_unavailable: plain('key', 'the matching private key is not kept', 'Nothing was uploaded. Issue the certificate again, or deliver a version whose key is kept.'),
    binding_endpoint_required: plain('alert', 'this binding needs an endpoint', 'Keep at least one endpoint for this binding, so that what it serves can be verified.'),
    binding_has_no_endpoint: plain('alert', 'the binding has no endpoint to probe', 'Add an endpoint to the binding if what it serves should be verified; without one it ends at bound.'),
    binding_not_delivered: plain('alert', 'nothing has been delivered to this binding yet', 'Deliver the certificate first, then probe.'),
    binding_not_bound: plain('alert', 'the delivery to this binding is not settled', 'Finish the delivery (retry or roll back), then probe again.'),
    binding_endpoints_changed: plain('swap', 'the endpoints changed during the probe', 'Probe again.'),
    delivery_needs_attention: plain('alert', 'the delivery still needs attention', 'Open the delivery and retry or roll it back; the probe only recorded what is served.'),
    binding_upload_replaced_afterwards: serverSummary,
    binding_upload_read_back_pending: {
      ...serverSummary,
      step: (c) => c.evidence?.canConfirmUploadNotApplied
        ? { text: checkUpload, want: 'retry' }
        : { text: 'Retry the delivery to read the selected certificate again.', want: 'retry' },
    },
  });
})();
