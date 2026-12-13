(() => {
  'use strict';
  const { register, serverSummary } = window.Vernimp.causes;

  register({
    f5_inherited_client_ssl: serverSummary,
  });
})();
