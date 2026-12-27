(() => {
  'use strict';
  const { register, serverSummary } = window.Vernimp.causes;
  register({
    styrimp_version_unsupported: serverSummary,
    styrimp_action_missing: serverSummary,
    styrimp_https_not_managed: serverSummary,
    styrimp_not_direct: serverSummary,
    styrimp_hostname_not_set: serverSummary,
    styrimp_hostname_mismatch: serverSummary,
    styrimp_certificate_changed: serverSummary,
    styrimp_certificate_refused: serverSummary,
    styrimp_busy: serverSummary,
    styrimp_deployment_running: serverSummary,
    styrimp_installing: serverSummary,
    styrimp_deployment_conflict: serverSummary,
    styrimp_certificate_restored: serverSummary,
    styrimp_certificate_uncertain: serverSummary,
  });
})();
