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
  register(Object.fromEntries(Object.entries(labels).map(([code, short]) => [
    code, { icon: 'alert', short, retryable: true, step(_cause, ctx) { return { want: ctx.retry ? 'retry' : '' }; } },
  ])));
})();
