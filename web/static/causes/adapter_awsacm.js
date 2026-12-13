(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, serverSummary } = V.causes;

  register({
    acm_import_unconfirmed: serverSummary,
    acm_request_refused: serverSummary,
    acm_authentication_failed: serverSummary,
    acm_permission_denied: serverSummary,
    acm_slot_ambiguous: serverSummary,
    acm_slot_unavailable: serverSummary,
    acm_arn_missing: serverSummary,
    acm_arn_owned_by_slot: serverSummary,
    acm_account_changed: serverSummary,
    acm_certificate_not_imported: serverSummary,
    acm_selection_changed: serverSummary,
    acm_response_invalid: serverSummary,
    acm_unavailable: serverSummary,
    acm_operation_refused: serverSummary,
  });
})();
