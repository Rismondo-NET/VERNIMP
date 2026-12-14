(() => {
  'use strict';
  const { register } = window.Vernimp.causes;
  const labels = {
    binding_ldaps_restored: "The previous LDAPS certificate was restored",
    binding_ldaps_restore_not_serving: "The previous LDAPS certificate could not be confirmed on port 636",
    worker_role_consent_required: "This Windows role needs local delivery consent",
    binding_ldaps_dc_unavailable: "Windows could not identify the selected domain controller",
    binding_ldaps_probe_unavailable: "The local LDAPS listener did not present a readable certificate",
    binding_ldaps_store_unavailable: "Windows could not open NTDS Personal",
    binding_ldaps_store_empty: "NTDS Personal needs an initial LDAPS certificate",
    binding_ldaps_store_ambiguous: "NTDS Personal contains multiple certificates",
    binding_ldaps_selection_uncertain: "NTDS Personal and port 636 report different certificates",
    binding_ldaps_intent_unsettled: "The previous LDAPS change needs repair",
    binding_ldaps_certificate_name: "The certificate does not name this domain controller",
    binding_ldaps_previous_key_missing: "The previous LDAPS certificate has no usable machine key",
    binding_ldaps_store_write_failed: "The NTDS certificate store update did not finish",
    binding_ldaps_refresh_failed: "AD DS did not confirm the LDAPS refresh",
    binding_winrm_unavailable: "The local WinRM configuration is unavailable",
    binding_winrm_listener_missing: "The selected WinRM HTTPS listener is missing or ambiguous",
    binding_winrm_set_failed: "WinRM did not confirm the HTTPS listener update",
    binding_winrm_shared_port: "WinRM needs a dedicated HTTPS listener",
    binding_iis_ssl_mode_mismatch: "The IIS binding mode differs from the pairing",
    binding_iis_payload_required: "This IIS binding mode needs Windows worker payload 1.1.23 or later",
    binding_sstp_unavailable: "The RRAS SSTP configuration is unavailable",
    binding_sstp_selection_uncertain: "RRAS and HTTP.sys report different SSTP selections",
    binding_sstp_shared_port: "The port 443 registrations do not match the selected SSTP owner",
    binding_sstp_set_failed: "RRAS did not confirm the SSTP certificate update",
    binding_sstp_http_sys_changed: "The SSTP update changed the expected HTTP.sys registrations",
    binding_rds_module_missing: "The RemoteDesktop module is unavailable",
    binding_rds_role_missing: "The selected local RDS role is unavailable",
    binding_rds_deployment_not_local: "The RDS deployment includes servers outside the enrolled host",
    binding_rds_web_shared_port: "The RD Web Access registration is missing, shared, or changed",
    binding_rds_set_failed: "RDS did not confirm the role certificate update",
    binding_https_role_scope_changed: "The HTTPS registrations changed during the role update",
  };
  // A retry repeats the same request. Where the host answered with a fact that a retry cannot change
  // (which domain controller, what NTDS Personal holds, which certificate the role selects, local
  // consent), the next step says what has to change first and no Retry is offered. The delivery can
  // be started again once that is done.
  const fixed = (text) => ({ retry: false, step: () => ({ text }) });
  // Pairs, not an object literal: the label table above is the one list of codes (internal/cause checks it).
  const steps = Object.fromEntries([
    ['worker_role_consent_required', fixed('Nothing was changed. Give local delivery consent for this Windows role on the host, then deliver again. Retrying without consent gets the same answer.')],
    ['binding_ldaps_dc_unavailable', fixed('Nothing was changed. Check that this host is the domain controller named in the binding and that AD DS runs there, then deliver again.')],
    ['binding_ldaps_certificate_name', fixed('Nothing was changed. Choose a certificate that contains the domain controller’s exact DNS name, then deliver again.')],
    ['binding_ldaps_store_ambiguous', fixed('Nothing was changed. Leave one LDAPS certificate in NTDS Personal on the host, then deliver again.')],
    ['binding_ldaps_previous_key_missing', fixed('Nothing was changed. The certificate selected today has no usable machine key, so it could not be restored after a failure. Repair it on the host, then deliver again.')],
    // NTDS Personal empty is no failure of the host: it is the place a first setup starts from. The check on
    // the binding tells apart a domain controller that already serves a certificate (it can be adopted) from
    // one that serves nothing (a first activation). Nothing is concluded from this answer alone.
    ['binding_ldaps_store_empty', {
      retry: false,
      step: (c, ctx = {}) => {
        const text = c.evidence?.servedFingerprint
          ? 'Port 636 serves a certificate, but NTDS Personal is empty, so AD DS takes it from another store. Nothing was changed. Check LDAPS setup on the binding: if the served certificate can be adopted, an administrator pins it in NTDS Personal as a separate, approved first setup.'
          : 'NTDS Personal is empty and port 636 presented no certificate VERNIMP could read. Nothing was changed. That alone does not show that LDAPS is off. Check LDAPS setup on the binding to find out what the domain controller serves and whether a first activation is possible.';
        return ctx.setupHref ? { text, want: 'link', href: ctx.setupHref, label: 'Check LDAPS setup' } : { text };
      },
    }],
    // Uncertain: the two readings disagree, so VERNIMP neither repeats nor guesses.
    ['binding_ldaps_selection_uncertain', {
      retry: false,
      step: (_c, ctx = {}) => {
        const text = 'NTDS Personal and port 636 report different certificates, so the current selection is uncertain. Nothing further was written. Check which certificate the domain controller serves (Check live), settle NTDS Personal on the host, then deliver again.';
        return ctx.setupHref ? { text, want: 'link', href: ctx.setupHref, label: 'Check LDAPS setup' } : { text };
      },
    }],
    ['binding_sstp_selection_uncertain', fixed('RRAS and HTTP.sys report different selections, so the current state is uncertain. Nothing further was written. Settle the SSTP certificate on the host, then deliver again.')],
    ['binding_winrm_shared_port', fixed('Nothing was changed. Give WinRM its own HTTPS listener on the host, then deliver again.')],
    ['binding_winrm_listener_missing', fixed('Nothing was changed. Create exactly one WinRM HTTPS listener for this binding on the host, then deliver again.')],
    ['binding_sstp_shared_port', fixed('Nothing was changed. Make the port 443 registrations match the selected SSTP owner on the host, then deliver again.')],
    ['binding_rds_module_missing', fixed('Nothing was changed. Install the RemoteDesktop PowerShell module on the host, then deliver again.')],
    ['binding_rds_role_missing', fixed('Nothing was changed. The selected RDS role is not on this host. Choose a role that exists here, then deliver again.')],
    ['binding_rds_deployment_not_local', fixed('Nothing was changed. This RDS deployment includes other servers; VERNIMP changes only the enrolled host. Manage it there, or bind a local role.')],
    ['binding_iis_ssl_mode_mismatch', fixed('Nothing was changed. Align the IIS binding mode with the pairing, or create a new binding for the current mode.')],
    ['binding_iis_payload_required', fixed('Nothing was changed. Update the agent on this host, then deliver again.')],
  ]);

  register(Object.fromEntries(Object.entries(labels).map(([code, short]) => [
    code, steps[code] ? { icon: 'alert', short, ...steps[code] }
      : { icon: 'alert', short, retryable: true, step(_cause, ctx) { return { want: ctx.retry ? 'retry' : '' }; } },
  ])));
})();
