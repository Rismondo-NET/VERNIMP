(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain } = V.causes;

  register({
    clock_offset: {
      icon: 'clock',
      short: 'unattended renewal is held back by this server’s clock or by recent orders',
      // The server's sentence, with its times in the console's form.
      headline: (c) => String(c.summary || '').replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ/g, (at) => V.ui.dateTime(at)),
      step: (c, ctx) => {
        const reason = c.evidence?.reason;
        const paused = ['late_orders', 'repeated_orders', 'order_limit'].includes(reason);
        return {
          text: reason === 'order_limit'
            ? 'Renewal resumes by itself, as described above. Force a renewal only if one is needed before then.'
            : paused
              ? 'Check this server’s clock, then force a renewal of the certificate.'
              // The alert of a CA profile comes without the reason: its sentence names it.
              : 'Where the sentence above names this server’s clock, check its time synchronisation, and the CA or a proxy if the CA’s header is not used. A renewal that is needed while it is held can be forced on the certificate.',
          want: paused && ctx.certificateHref ? 'link' : '',
          href: ctx.certificateHref,
          label: 'Open the certificate',
        };
      },
    },
    ca_csr_refused: {
      icon: 'certificate',
      short: 'the certificate authority refused the signing request',
      headline: () => 'The certificate authority refused the signing request. Check the requested names, key type and key size against the CA’s issuing policy.',
    },
    ca_authorization_required: {
      icon: 'certificate',
      short: 'the CA needs fresh domain validation',
      step: (_cause, ctx) => ({
        text: 'Validate every name in the CA account, including wildcards, then retry. If the CA requires DNS-01 on every order, create a certificate with a DNS provider.',
        want: 'link',
        href: ctx.certificateHref || '#certificates',
        label: ctx.certificateHref ? 'Open certificate' : 'Open certificates',
      }),
    },
    ca_name_refused: {
      icon: 'certificate',
      short: 'the certificate authority refused a requested name',
      step: (c, ctx) => ({
        text: 'Check the requested names, including any wildcard, against the CA’s issuing policy. If Retry is available, use it after the CA permits all names.',
        want: 'link',
        href: ctx.certificateHref || '#certificates',
        label: ctx.certificateHref ? 'Open certificate' : 'Open certificates',
      }),
    },
    ca_eab_required: plain('key', 'the CA needs an EAB credential that its profile does not have', 'Get the EAB key ID and HMAC key from the CA, add them to the CA profile, then retry.', '#settings/ca', 'Open certificate authorities'),
    ca_names_not_allowed: plain('certificate', 'the CA does not allow a requested name', 'Change the name, or have the allowed names of this CA changed.', '#settings/ca', 'Open certificate authorities'),
    certificate_environment_too_low: plain('warning', 'the certificate environment is below that of a selected profile', 'Choose the highest environment of the selected CA and DNS providers or higher.'),
    caa_forbidden: plain('alert', 'a CAA record forbids issuance', 'Review the record and suggested change in the cause, then retry the parked issuance after DNS is corrected.', '#certificates', 'Open certificates'),
    ca_eab_rejected: plain('key', 'the CA refused the EAB credential', 'Create a new EAB credential at the CA, replace it on the CA profile, then retry. The refused one is not sent again.', '#settings/ca', 'Open certificate authorities'),
    renewal_not_extended: plain('clock', 'the renewed certificate expires no later than its predecessor', 'An administrator should check the CA subscription. For a repaired account, choose More → Edit automatic renewal… → Renew now. A new account requires a new CA profile and certificate.'),
    renewal_too_soon: plain('clock', 'the CA asked for a second early replacement', 'Read the server’s note: it says what is planned and what you can do.'),
    revoked_in_use: plain('refused', 'a revoked certificate is still in use', 'Open the certificate and choose Renew now.',
      (_, ctx) => ctx.certificateHref || '#certificates', 'Open certificate'),
    leaked_key: plain('refused', 'a leaked private key is still valid', 'Open the certificate and follow the steps under Replace the leaked key.',
      (_, ctx) => ctx.certificateHref || '#certificates', 'Open certificate'),
    key_leaked: plain('refused', 'the private key was reported as leaked', 'Ask the holder of the key to create a new one and to send a new request. A retry is refused as long as the key is marked as leaked.'),
    clock_skew: plain('clock', 'this server’s clock and the CA’s dates disagree', 'Check time synchronisation on this server. The note says what is planned.'),
  });
})();
