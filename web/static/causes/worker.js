(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain, holds, releaseCommand } = V.causes;
  const hostHref = (c) => (c.evidence?.hostId ? `#hosts/${c.evidence.hostId}` : '#hosts');
  const RELEASE_HOLD = 'The computer holds this address and port. Check the certificate registrations and the IIS bindings there. Then release the hold and retry.';
  const RELEASE_COMMANDS = [{ title: 'Show the certificate registrations', text: 'netsh http show sslcert' }, releaseCommand('Release the hold')];
  /** A step of a worker's write: while the host holds the place, a retry is refused there until it is released. */
  const workerStep = (icon, short, text, heldText = RELEASE_HOLD) => ({
    icon, short,
    step: (c, ctx) => ({ text: holds(c) ? heldText : text, commands: holds(c) ? RELEASE_COMMANDS : [], want: ctx.retry ? 'retry' : '' }),
  });

  register({
    host_suspended_after_restore: plain('pause', 'the computer is paused after a restore', 'Compare the key fingerprint on the computer with the one here, then resume it. Deliveries to it wait until you do.', hostHref, 'Open computer'),
    host_identity_expired: plain('expired', 'the computer’s identity expired', 'The page of the computer says what to do: start it again, resume it, or run the current setup on it. Deliveries to it wait.', hostHref, 'Open computer'),
    host_identity_expiring: plain('clock', 'the agent has not renewed its identity', 'Check that the agent is running and can reach the agent address. It then renews by itself.', hostHref, 'Open computer'),
    host_identity_copied: plain('devices', 'two computers use one key', 'Find the right one and switch the other off, for example a cloned or restored virtual machine. If you do not know the other computer, remove this one and set it up again with a new key.', hostHref, 'Open computer'),
    host_identity_returned: plain('devices', 'the computer came back after its identity had ended', 'Check that somebody switched this computer on again. If nobody did, open the computer and remove it.', hostHref, 'Open computer'),
    host_revoked: plain('refused', 'the computer was removed', 'Deliveries to it are parked until an approved computer is available. To use the computer again, run the setup of this server on it: on Windows choose Connect again, on Linux type yes when it asks to start again with a new key.', '#hosts', 'Open Agents'),
    host_inspect_only: plain('pause', 'the computer is in inspect-only mode', 'An administrator can switch the computer to delivery on its page. Until then it only reads.', hostHref, 'Open computer'),
    renewal_unseen: plain('clock', 'the renewal of a certificate cannot be seen', 'If the agent is out of date, update it. Then choose Inspect now on the page of the computer. If the agent is current, it could not read the settings of the connector: check on the computer that the connector works.', hostHref, 'Open computer'),
    host_silent: plain('unreachable', 'the computer is not asking for work', 'Check that the agent is running and can reach the agent address. Deliveries wait for the computer to ask.', hostHref, 'Open computer'),
    worker_lease_unknown: plain('alert', 'the computer took a step and did not report the outcome', 'VERNIMP reads the result back before repeating a write. Look at the computer’s page for what it last reported.', hostHref, 'Open computer'),
    worker_binding_shared: plain('devices', 'two places share one certificate', 'Changing it would affect both, so no bind was offered. Give each place its own address and port.'),
    worker_reported_expiry: plain('expired', 'the computer reported the previous certificate as expired', 'The server has no expiry of its own and did not restore it. Check what the computer serves.'),
    rdgw_restart_may_be_needed: plain('alert', 'the gateway still serves the previous certificate', 'A restart of the gateway service in a maintenance window may be needed.'),
    exchange_elsewhere: plain('alert', 'the checked address still presents the previous certificate', 'On the computer itself, every mail service of Exchange presents the new one. Another server or a load balancer answers at the address that VERNIMP checks. Correct the address of the place, then check it again.'),
    service_restart_needed: plain('alert', 'the service still serves the previous certificate', 'The new certificate is selected. Restart the service at a suitable time, then check the place again. The agent can restart it on later deliveries if the computer allows that under Windows service roles.'),
    local_key_missing: plain('alert', 'the private key is no longer on the computer', 'Renew the certificate. The computer then makes a new key. VERNIMP never had the old one.', (c) => (c.evidence?.certificateId ? `#certificates/${c.evidence.certificateId}` : '#certificates'), 'Open certificate'),
    worker_import_not_completed: plain('alert', 'the computer did not complete the import', 'Check local read-only mode, artifact availability and the certificate store on the computer, then retry.', undefined),
    worker_bind_not_completed: workerStep('alert', 'the computer did not complete the bind', 'Check local read-only mode, whether the agent imported the certificate, shared addresses and what the computer actually serves, then retry.'),
    worker_bind_written_with_side_effect: workerStep('alert', 'the computer wrote the certificate and reported a side effect', 'Nothing was undone. Check worker.log on the computer and what it serves, for IIS also netsh http show sslcert, then retry.', `${RELEASE_HOLD} Nothing was undone.`),
    worker_refused_by_host: workerStep('refused', 'the computer refused the change', 'Nothing was written. Correct what is named above, on the computer or in the settings of the place, then retry.'),
  });
})();
