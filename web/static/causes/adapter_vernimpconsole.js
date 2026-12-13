(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain, serverSummary } = V.causes;

  register({
    console_names: plain('certificate', 'the console has no certificate for some names it answers to', 'For each affected DNS name, open Settings → Console address → Console certificate. Choose a matching certificate or create one, review the binding and verify delivery. Clients need to trust the issuer.'),
    console_certificate: serverSummary,
  });
})();
