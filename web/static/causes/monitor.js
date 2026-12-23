(() => {
  'use strict';
  const V = window.Vernimp;
  const { register } = V.causes;

  register({
    manual_csr_ready: {
      icon: 'certificate',
      short: 'a renewal CSR is ready',
      step: (_, context) => ({
        text: 'Download the CSR, send it to the signing CA, then upload the signed certificate and chain.',
        want: 'link',
        href: context.certificateHref || '#certificates',
        label: 'Open certificates',
      }),
    },
    monitor_address_refused: {
      icon: 'refused',
      short: 'the address is outside the networks VERNIMP may check',
      step: () => (V.ui.may('manage')
        ? { text: 'Add the address to the scan allowlist, or enter another one.', want: 'link', href: '#discovery/sources', label: 'Open sources' }
        : { text: 'Ask an administrator to add the address to the scan allowlist.' }),
    },
    monitor_fingerprint_alternating: {
      icon: 'certificate',
      short: 'the endpoint alternates between two certificates',
      step: () => ({ text: 'Check which certificates the servers behind this address are serving.' }),
    },
  });
})();
