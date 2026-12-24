(() => {
  'use strict';
  const V = window.Vernimp;
  const { register, plain } = V.causes;

  // Older jobs used invalid_response for both HTTP errors and unreadable content.
  // Only the recorded response can distinguish them. Watch settings can change.
  function ctStatus(cause) {
    const status = cause.evidence?.status;
    return Number.isInteger(status) && status >= 100 && status <= 599 && status !== 200 ? status : null;
  }

  function ctResponse(short) {
    return {
      icon: 'refused', short,
      headline(cause) {
        const status = ctStatus(cause);
        if (!status) return cause.summary;
        const host = cause.evidence.host || 'The log source';
        return `${host} returned HTTP ${status}${status === 404 ? ' (not found)' : ''}.`;
      },
      step(cause) {
        const status = ctStatus(cause);
        if (!status) return null;
        const check = V.ui.may('manage') ? 'Check' : 'Ask an administrator to check';
        const switchNote = status === 404 ? ' HTTP 404 does not trigger a switch.' : '';
        return {
          text: `${check} the provider and HTTPS endpoint in Discovery → Sources.${switchNote} ` +
            'For timeouts or HTTP 429, 500, 502, 503 or 504, an administrator can select a second provider under Public logs → Edit → Fallback log source. ' +
            'Use crt.sh or Cert Spotter only if the provider is authorized to receive the domain.',
          want: 'link', href: V.ui.may('read') ? '#discovery/sources' : '', label: 'Review log sources',
        };
      },
    };
  }

  register({
    discovery_expiring: { icon: 'clock', short: 'the certificate expires soon' },
    discovery_expired: { icon: 'expired', short: 'the certificate expired' },
    discovery_weak_key: { icon: 'key', short: 'the public key is weak or unsupported' },
    discovery_weak_signature: { icon: 'certificate', short: 'the leaf signature algorithm is weak' },
    discovery_name_mismatch: { icon: 'certificate', short: 'the certificate does not cover this name' },
    discovery_chain_incomplete: { icon: 'certificate', short: 'the presented chain lacks an intermediate' },
    discovery_chain_untrusted: { icon: 'certificate', short: 'the presented chain did not verify' },
    discovery_self_signed: { icon: 'certificate', short: 'the self-signed leaf is outside the trusted roots' },
    discovery_key_reused: { icon: 'key', short: 'distinct certificates share the public key' },
    discovery_scan_refused: { icon: 'refused', short: 'the scan allowlist refused this endpoint' },
    discovery_scan_unreachable: { icon: 'unreachable', short: 'the scan could not connect' },
    discovery_scan_no_answer: { icon: 'clock', short: 'the endpoint did not answer before the scan deadline' },
    discovery_scan_name_unresolved: { icon: 'unreachable', short: 'the endpoint name could not be resolved' },
    discovery_scan_protocol: { icon: 'unreachable', short: 'the endpoint did not complete TLS negotiation' },
    discovery_scan_unknown: { icon: 'unreachable', short: 'the scan outcome is unknown' },
    discovery_scan_internal_error: { icon: 'alert', short: 'not checked, because VERNIMP had an internal error' },
    discovery_scan_stopped: { icon: 'pause', short: 'the scan was paused or its settings changed' },
    discovery_scan_failed: { icon: 'alert', short: 'the discovery scan needs attention' },
    discovery_ldap_encoding: { icon: 'refused', short: 'the server used an unsupported LDAP reply encoding' },
    discovery_ct_external_certificate: { icon: 'certificate', short: 'CT reported unknown issuances' },
    discovery_unexpected_issuer: { icon: 'certificate', short: 'the issuer is outside the expected issuers' },
    discovery_ct_poll_failed: { icon: 'alert', short: 'the CT poll needs attention' },
    discovery_ct_invalid_response: ctResponse('the log source returned an invalid response'),
    discovery_ct_http_error: ctResponse('the log source returned an unexpected HTTP status'),
    discovery_ct_redirect: { icon: 'refused', short: 'the log source redirected the request' },
    discovery_ct_source_refused: { icon: 'refused', short: 'the log source address or certificate was refused' },
    discovery_ct_token_rejected: { icon: 'refused', short: 'the log source rejected the token' },
    discovery_ct_roots_missing: { icon: 'certificate', short: 'the log source needs public TLS roots' },
    discovery_ct_poll_stopped: { icon: 'pause', short: 'the domain watch was paused or its settings changed' },
    discovery_delivered_mismatch: { icon: 'certificate', short: 'the endpoint serves a different certificate' },
    discovery_pfx_password: { icon: 'key', short: 'the password did not unlock the PFX' },
    discovery_key_mismatch: { icon: 'key', short: 'the private key does not match the leaf' },
    discovery_upload_too_large: { icon: 'refused', short: 'the upload is too large' },
    discovery_import_invalid: { icon: 'refused', short: 'the certificate and key could not be read' },
    discovery_import_leaf: { icon: 'certificate', short: 'the leaf does not match the sighting and definition' },
    discovery_import_restricted: { ...plain('refused', 'the imported version is restricted to its original binding', 'Renew the certificate. The new version can be delivered here.',
      (c) => '#certificates' + (c.evidence?.certificateId ? '/' + encodeURIComponent(c.evidence.certificateId) : ''), 'Open the certificate'), retry: false },
    discovery_claim_names: { icon: 'certificate', short: 'the current workflow cannot renew these names' },
    discovery_claim_dns: { icon: 'dns', short: 'no DNS provider covers these names' },
  });
})();
