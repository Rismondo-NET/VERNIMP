(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain } = V.causes;

  register({
    ca_environment_required: plain('certificate', 'the CA belongs to another environment', 'Choose the environment of its root certificate or Production.'),
    ca_reissue_waits: {
      icon: 'approval',
      short: 'a replacement of certificates waits for an administrator',
      step: (c) => ({ text: 'Open the replacement. It says what it needs and then goes on by itself.', want: 'link',
        href: c.evidence.reissueId ? '#certificates/replace/' + encodeURIComponent(c.evidence.reissueId) : '#settings/ca/reissue/' + encodeURIComponent(c.evidence.caProfileId), label: 'Open the replacement' }),
    },
    issuing_ca_trust_changed: {
      icon: 'certificate',
      short: 'the CA is no longer allowed in its environment',
      step: (c) => ({ text: 'Allow the CA for this environment again under Settings → Server settings → Certificate authorities, or move its certificates to another CA. Until then they are neither renewed nor delivered.', want: 'link',
        href: '#settings/ca?profile=' + encodeURIComponent(c.evidence.caProfileId), label: 'Open CA' }),
    },
    issuing_ca_expiring: {
      icon: 'expired',
      short: 'the issuing CA chain is expiring',
      step: (c) => ({ text: 'Renew this CA certificate before issuing more leaves.', want: 'link',
        href: '#settings/ca/vernimp/' + encodeURIComponent(c.evidence.caProfileId), label: 'Open CA' }),
    },
    issuing_ca_expiry_check_failed: {
      icon: 'expired',
      short: 'the issuing CA expiry check failed',
      step: (c) => ({ text: 'Review the issuing CA’s chain and expiry notice settings.', want: 'link',
        href: c.evidence.caProfileId ? '#settings/ca/vernimp/' + encodeURIComponent(c.evidence.caProfileId) : '#settings/ca', label: 'Open CA' }),
    },
    issuing_ca_retired: {
      icon: 'certificate',
      short: 'the issuing CA retired without a successor',
      step: () => ({ text: 'Choose an active CA for the replacement certificate.', want: 'link',
        href: '#certificates/new', label: 'New certificate' }),
    },
    crl_publication_failed: {
      icon: 'certificate',
      short: 'the CRL could not be published',
      step: (c) => ({ text: 'Check the issuing CA and its vault key. If automatic publication is parked, retry from the CA page.', want: 'link',
        href: '#settings/ca/vernimp/' + encodeURIComponent(c.evidence.caProfileId), label: 'Open CA' }),
    },
    issuing_ca_crl_restore_hold: {
      icon: 'pause',
      short: 'restore quarantine holds CRL publication',
      step: () => ({ text: 'Review the restored inventory and acknowledge the restore before the CRL expires.', want: 'link',
        href: '#settings/backup', label: 'Review restore' }),
    },
  });
})();
