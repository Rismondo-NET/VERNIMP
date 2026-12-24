(() => {
  'use strict';
  const { register, serverSummary } = window.Vernimp.causes;
  register({
    routeros_version_unsupported: serverSummary,
    routeros_rest_off: serverSummary,
    routeros_permission_missing: serverSummary,
    routeros_place_missing: serverSummary,
    routeros_place_off: serverSummary,
    routeros_other_listener: serverSummary,
    routeros_needs_rsa: serverSummary,
    routeros_import_refused: serverSummary,
    routeros_import_not_shown: serverSummary,
    routeros_file_left: serverSummary,
    routeros_certificate_used: serverSummary,
    routeros_use_unread: serverSummary,
    routeros_too_slow: serverSummary,
    routeros_certificate_renamed: serverSummary,
    routeros_certificate_replaced: serverSummary,
  });
})();
