(() => {
  'use strict';
  const { register, serverSummary } = window.Vernimp.causes;
  register({
    redfish_https_missing: serverSummary,
    redfish_profile_unavailable: serverSummary,
  });
})();
