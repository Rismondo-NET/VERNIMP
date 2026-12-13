(() => {
  'use strict';
  const { register } = window.Vernimp.causes;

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
    monitor_fingerprint_alternating: {
      icon: 'certificate',
      short: 'the endpoint alternates between two certificates',
      step: () => ({ text: 'Check which certificates the servers behind this address are serving.' }),
    },
  });
})();
