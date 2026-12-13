(() => {
  'use strict';
  const { register, plain } = window.Vernimp.causes;
  register({
    adcs_name_policy: plain('certificate', 'the AD CS profile refused a DNS name', 'Review the certificate names and the CA profile’s allowed names and suffixes.', '#settings/ca', 'Open certificate authorities'),
    adcs_agent_wait: plain('clock', 'waiting for the Windows enrollment agent', 'Check that the assigned agent is connected and in Deliver mode.', '#hosts', 'Open Hosts'),
    adcs_pair_not_allowed: plain('lock', 'the Windows agent refused the CA and template pair', 'Check the exact pair in adcs-operations.json on the enrolled host.'),
    adcs_agent_name_policy: plain('lock', 'the Windows agent refused a DNS name', 'Check the pair’s allowed suffixes in adcs-operations.json.'),
    adcs_rpc_not_dispatched: plain('clock', 'the CA did not receive the request', 'Check connectivity from the enrolled Windows agent to the CA.'),
    adcs_lease_not_used: plain('clock', 'the Windows agent could not use its lease', 'Check that the enrolled agent is connected and in Deliver mode.'),
    adcs_submit_reply_missing: plain('alert', 'the Windows agent could not confirm the CA reply', 'Look for the original request in CA history.'),
    adcs_receipt_unavailable: plain('alert', 'the agent receipt could not identify the request', 'Look for the original request in CA history.'),
    adcs_ca_error: plain('alert', 'AD CS returned an error', 'Check the request in CA history.'),
    adcs_issued_out_of_band: plain('alert', 'AD CS marked the request issued out of band', 'Verify the request ID in CA history and revoke its certificate at the CA.'),
    adcs_request_revoked: plain('alert', 'AD CS reports that the request was revoked', 'Check the revocation in CA history.'),
    adcs_candidate_denied: plain('alert', 'the CA denied the entered request ID', 'Check CA history for the original request and update the ID on the certificate page.'),
    adcs_client_unavailable: plain('alert', 'Windows enrollment is unavailable', 'Check ICertRequest on the enrolled Windows host.'),
    adcs_request_pending: plain('clock', 'waiting for approval at the AD CS CA', 'The certificate page shows the request ID for the CA manager.'),
    adcs_request_unknown: plain('alert', 'the AD CS outcome is unknown', 'Check CA history. The AD CS request panel shows the available recovery actions.'),
    adcs_request_denied: plain('alert', 'AD CS denied the request', 'Review the CA disposition on the certificate page.'),
    adcs_invalid_certificate: plain('certificate', 'AD CS returned an invalid certificate', 'Verify the request ID in CA history and revoke its certificate at the CA. Then check the template and profile settings.', '#settings/ca', 'Open certificate authorities'),
    adcs_profile_environment: plain('lock', 'the AD CS trust anchors do not match the profile environment', 'Review the trust anchors configured for this installation.'),
    worker_logging_policy: plain('lock', 'the Windows logging policy refused enrollment', 'Review the local Windows worker logging policy.'),
  });
})();
