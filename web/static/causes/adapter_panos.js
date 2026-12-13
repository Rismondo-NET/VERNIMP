(() => {
  'use strict';
  const { register, plain, serverSummary } = window.Vernimp.causes;
  register({
    panos_candidate_scope: plain('refused', 'PAN-OS candidate changes exceed this delivery', 'Review the dedicated API administrator’s pending changes on the firewall, then retry.'),
    panos_commit_busy: plain('clock', 'PAN-OS has a commit or a lock in progress', 'Wait for the commit to finish or for the owner to release the lock, then retry.'),
    panos_mixed_phase: plain('refused', 'PAN-OS management and service bindings need separate deliveries', 'Pair the management binding in a separate consumer.'),
    panos_duplicate_leaf: plain('refused', 'PAN-OS already holds this leaf under another name', 'Check the existing certificate and its assignments on the firewall.'),
    panos_commit_failed: serverSummary,
    panos_management_address_unresolved: serverSummary,
  });
})();
