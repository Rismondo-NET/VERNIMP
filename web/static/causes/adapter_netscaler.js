(() => {
  'use strict';
  const { register, serverSummary } = window.Vernimp.causes;

  register({
    netscaler_certkey_unsupported: serverSummary,
    netscaler_references_changed: serverSummary,
    netscaler_directory_contents: serverSummary,
    netscaler_issuer_certkey: serverSummary,
  });
})();
