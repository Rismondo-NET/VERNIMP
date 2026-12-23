(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain, holds } = V.causes;
  const hostHref = (c) => (c.evidence?.hostId ? `#hosts/${c.evidence.hostId}` : '#hosts');
  const RELEASE_HOLD = 'The host holds this address and port. Check netsh http show sslcert and the IIS bindings there, release the hold with Clear-WorkerHold.ps1, then retry.';
  /** A step of a worker's write: while the host holds the place, a retry is refused there until it is released. */
  const workerStep = (icon, short, text, heldText = RELEASE_HOLD) => ({
    icon, short,
    step: (c, ctx) => ({ text: holds(c) ? heldText : text, want: ctx.retry ? 'retry' : '' }),
  });

  register({
    host_suspended_after_restore: plain('pause', 'the host is paused after a restore', 'Compare the key fingerprint on the host with the one here, then reinstate it. Deliveries to it wait until you do.', hostHref, 'Open the host'),
    host_identity_expired: plain('expired', 'the host’s identity expired', 'Enroll and confirm the host again. Deliveries to it wait.', hostHref, 'Open the host'),
    host_identity_expiring: plain('clock', 'the agent has not renewed its identity', 'Check that the agent is running and can reach the worker HTTPS address. It then renews by itself. After the expiry the host has to enroll and be confirmed again.', hostHref, 'Open the host'),
    host_revoked: plain('refused', 'the host was revoked', 'Deliveries to it are parked until an approved host is available. A revoked host must enroll again.', '#hosts', 'Open hosts'),
    host_inspect_only: plain('pause', 'the host is in inspect-only mode', 'An administrator can switch the host to delivery on its page. Until then it only reads.', hostHref, 'Open the host'),
    host_silent: plain('unreachable', 'the host is not asking for work', 'Check that the agent is running and can reach the worker HTTPS address. Deliveries wait for the host to ask.', hostHref, 'Open the host'),
    worker_lease_unknown: plain('alert', 'the host took a step and did not report the outcome', 'VERNIMP reads the result back before repeating a write. Look at the host’s page for what it last reported.', hostHref, 'Open the host'),
    worker_binding_shared: plain('devices', 'two bindings share one certificate', 'Changing it would affect both, so no bind was offered. Give each binding its own address and port.'),
    worker_reported_expiry: plain('expired', 'the host reported the previous certificate as expired', 'The server has no expiry of its own and did not restore it. Check what the host serves.'),
    rdgw_restart_may_be_needed: plain('alert', 'the gateway still serves the previous certificate', 'A restart of the gateway service in a maintenance window may be needed.'),
    service_restart_needed: plain('alert', 'the service still serves the previous certificate', 'The new certificate is selected. Restart the service at a suitable time, then check the binding again. The agent can restart it on later deliveries if the host allows that under Windows service roles.'),
    worker_import_not_completed: plain('alert', 'the host did not complete the import', 'Check local read-only mode, artifact availability and the certificate store on the host, then retry.', undefined),
    worker_bind_not_completed: workerStep('alert', 'the host did not complete the bind', 'Check local read-only mode, whether the agent imported the certificate, shared endpoints and what the host actually serves, then retry.'),
    worker_bind_written_with_side_effect: workerStep('alert', 'the host wrote the certificate and reported a side effect', 'Nothing was undone. Check worker.log on the host and what it serves, for IIS also netsh http show sslcert, then retry.', `${RELEASE_HOLD} Nothing was undone.`),
    worker_refused_by_host: workerStep('refused', 'the host refused the change', 'Nothing was written. Correct what is named above, on the host or in the binding, then retry.'),
  });
})();
