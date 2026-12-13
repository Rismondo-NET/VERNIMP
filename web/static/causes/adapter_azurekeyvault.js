(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, serverSummary } = V.causes;

  register({
    keyvault_import_unconfirmed: serverSummary,
    keyvault_authentication_failed: serverSummary,
    keyvault_permission_denied: serverSummary,
    keyvault_response_invalid: serverSummary,
    keyvault_selection_changed: serverSummary,
    keyvault_version_disabled: serverSummary,
    keyvault_request_refused: serverSummary,
    keyvault_pfx_unavailable: serverSummary,
    keyvault_unavailable: serverSummary,
    keyvault_operation_refused: serverSummary,
  });
})();
