(() => {
  'use strict';
  const { register, serverSummary } = window.Vernimp.causes;
  register({
    flytimp_version_unsupported: serverSummary,
    flytimp_action_missing: serverSummary,
    flytimp_https_not_managed: serverSummary,
    flytimp_not_direct: serverSummary,
    flytimp_hostname_not_set: serverSummary,
    flytimp_hostname_mismatch: serverSummary,
    flytimp_certificate_changed: serverSummary,
    flytimp_certificate_refused: serverSummary,
    flytimp_busy: serverSummary,
    flytimp_deployment_running: serverSummary,
    flytimp_installing: serverSummary,
    flytimp_deployment_conflict: serverSummary,
    flytimp_certificate_restored: serverSummary,
    flytimp_certificate_uncertain: serverSummary,
  });
})();
