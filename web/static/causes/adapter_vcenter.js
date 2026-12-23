(() => {
  'use strict';
  const { register, serverSummary } = window.Vernimp.causes;
  register({
    vcenter_machine_ssl_missing: serverSummary,
    vcenter_issuer_untrusted: serverSummary,
    vcenter_certificate_key_type: { ...serverSummary, retry: false, otherCertificate: true },
    vcenter_names_missing: serverSummary,
  });
})();
