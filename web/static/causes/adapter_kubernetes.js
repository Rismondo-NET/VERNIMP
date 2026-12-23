(() => {
  'use strict';
  const { register, serverSummary } = window.Vernimp.causes;
  // The plan of this delivery no longer fits the cluster, so a retry would stop at the same place.
  const planAgain = (short) => ({ ...serverSummary, short, retry: false });
  register({
    kubernetes_untrusted: serverSummary,
    kubernetes_api_unexpected: serverSummary,
    kubernetes_version_unsupported: serverSummary,
    kubernetes_token_format: serverSummary,
    kubernetes_token_expired: serverSummary,
    kubernetes_not_service_account: serverSummary,
    kubernetes_access_missing: serverSummary,
    kubernetes_list_not_allowed: serverSummary,
    kubernetes_list_limited: serverSummary,
    kubernetes_namespace_missing: serverSummary,
    kubernetes_secret_missing: serverSummary,
    kubernetes_secret_type: serverSummary,
    kubernetes_secret_immutable: serverSummary,
    kubernetes_secret_owned: serverSummary,
    kubernetes_secret_deleting: serverSummary,
    kubernetes_secret_changed: serverSummary,
    kubernetes_secret_appeared: planAgain('the secret was created by someone else meanwhile'),
    kubernetes_secret_created: planAgain('the secret did not exist before this delivery'),
    kubernetes_secret_replaced: planAgain('the secret was deleted and created again'),
    kubernetes_secret_deleted: planAgain('the secret was deleted'),
    kubernetes_certificate_changed: planAgain('the certificate, chain or key in the secret was changed'),
    kubernetes_refused: serverSummary,
  });
})();
