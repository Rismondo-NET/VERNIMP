package cause

// STYRIMP takes its console certificate through the same API as FLYTIMP.
const (
	STYRIMPVersionUnsupported   = "styrimp_version_unsupported"
	STYRIMPActionMissing        = "styrimp_action_missing"
	STYRIMPHTTPSNotManaged      = "styrimp_https_not_managed"
	STYRIMPNotDirect            = "styrimp_not_direct"
	STYRIMPHostnameNotSet       = "styrimp_hostname_not_set"
	STYRIMPHostnameMismatch     = "styrimp_hostname_mismatch"
	STYRIMPCertificateChanged   = "styrimp_certificate_changed"
	STYRIMPCertificateRefused   = "styrimp_certificate_refused"
	STYRIMPBusy                 = "styrimp_busy"
	STYRIMPDeploymentRunning    = "styrimp_deployment_running"
	STYRIMPInstalling           = "styrimp_installing"
	STYRIMPDeploymentConflict   = "styrimp_deployment_conflict"
	STYRIMPCertificateRestored  = "styrimp_certificate_restored"
	STYRIMPCertificateUncertain = "styrimp_certificate_uncertain"
)

func init() {
	registerCertificateConsole("styrimp", certificateConsole{
		name:        "STYRIMP",
		unsupported: "Update STYRIMP to version 0.2.0 or later, then try again.",
		notManaged:  "The certificate service of this STYRIMP is not set up, so it cannot take a certificate. Run the update script of the installed STYRIMP version on its server, then try again.",
		noHostname:  "STYRIMP has no console host name. Set it on the STYRIMP server, then deliver again. Nothing was changed.",
		changed:     "STYRIMP uses a different certificate than the one this delivery was planned to replace, or the certificate saved on its server is not the one it serves. Nothing was overwritten. Compare both on the STYRIMP server, correct a difference there, then deliver again.",
		actions:     "Create a credential with Read and Replace under Settings → Certificate in STYRIMP and replace the one stored here.",
		names:       "Add the name to the certificate. STYRIMP needs its internal and, if one is set, its external host name in it.",
		log:         "Check the log of styrimp-certificate.service on the STYRIMP server, then retry.",
	})
}
