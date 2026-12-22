package cause

const (
	FLYTIMPVersionUnsupported   = "flytimp_version_unsupported"
	FLYTIMPActionMissing        = "flytimp_action_missing"
	FLYTIMPHTTPSNotManaged      = "flytimp_https_not_managed"
	FLYTIMPNotDirect            = "flytimp_not_direct"
	FLYTIMPHostnameNotSet       = "flytimp_hostname_not_set"
	FLYTIMPHostnameMismatch     = "flytimp_hostname_mismatch"
	FLYTIMPCertificateChanged   = "flytimp_certificate_changed"
	FLYTIMPCertificateRefused   = "flytimp_certificate_refused"
	FLYTIMPBusy                 = "flytimp_busy"
	FLYTIMPDeploymentRunning    = "flytimp_deployment_running"
	FLYTIMPInstalling           = "flytimp_installing"
	FLYTIMPDeploymentConflict   = "flytimp_deployment_conflict"
	FLYTIMPCertificateRestored  = "flytimp_certificate_restored"
	FLYTIMPCertificateUncertain = "flytimp_certificate_uncertain"
)

func init() {
	registerFixedSentences(map[string]string{
		FLYTIMPVersionUnsupported:   "This FLYTIMP cannot take its console certificate through the API. Update FLYTIMP to version 0.57.0 or later, then try again.",
		FLYTIMPHTTPSNotManaged:      "This FLYTIMP has no HTTPS listener of its own, so it cannot take a certificate. Install the certificate on the system in front of it that serves HTTPS.",
		FLYTIMPNotDirect:            "The certificate at this address is not the one FLYTIMP reports, so another system answers in front of it. Use the address of the FLYTIMP listener itself.",
		FLYTIMPHostnameNotSet:       "FLYTIMP has no Console HTTPS address. Set it in the FLYTIMP settings, then deliver again. Nothing was changed.",
		FLYTIMPCertificateChanged:   "FLYTIMP now serves a different certificate than the one this delivery was planned to replace. It was not overwritten. Check who changed it, then deliver again.",
		FLYTIMPBusy:                 "FLYTIMP is running an update, a restore or a storage operation. Nothing was changed. The delivery waits and tries again.",
		FLYTIMPDeploymentRunning:    "FLYTIMP is installing another certificate. Nothing was changed by this delivery. It waits and tries again.",
		FLYTIMPInstalling:           "FLYTIMP has accepted the certificate and is still installing it. VERNIMP asks for the result and does not send it again.",
		FLYTIMPDeploymentConflict:   "FLYTIMP already used the ID of this delivery for another certificate. Nothing was changed. Retry to deliver under a new ID.",
		FLYTIMPCertificateUncertain: "FLYTIMP could neither finish the change nor confirm that the previous certificate is back. Check the certificate on the FLYTIMP server, then retry.",
	})
	registerSentences(map[string]func(Cause, bool) string{
		FLYTIMPActionMissing: func(c Cause, _ bool) string {
			s := "The FLYTIMP credential does not allow an action this target needs"
			if a := text(c.Evidence, "action"); a != "" {
				s = "The FLYTIMP credential does not allow the action " + a
			}
			return s + ". Create a credential with platform-certificate:read and platform-certificate:write in FLYTIMP and replace the one stored here."
		},
		FLYTIMPHostnameMismatch: func(c Cause, _ bool) string {
			s := "The certificate does not cover the host name of the FLYTIMP console"
			if h := text(c.Evidence, "hostname"); h != "" {
				s += " (" + h + ")"
			}
			return s + ". Add the name to the certificate or correct the Console HTTPS address in FLYTIMP. Nothing was changed."
		},
		FLYTIMPCertificateRefused: func(c Cause, _ bool) string {
			s := "FLYTIMP refused the certificate and changed nothing."
			if r := text(c.Evidence, "reason"); r != "" {
				s += " FLYTIMP says: " + r
			}
			return s
		},
		FLYTIMPCertificateRestored: func(c Cause, _ bool) string {
			why := "FLYTIMP could not install the certificate"
			switch text(c.Evidence, "code") {
			case "WRITE_FAILED":
				why = "FLYTIMP could not store the certificate"
			case "LISTENER_CHECK_FAILED":
				why = "The FLYTIMP listener did not serve the certificate after the change"
			case "INTERRUPTED":
				why = "FLYTIMP stopped while it was installing the certificate"
			}
			return why + ". It put the previous certificate back and checked that it is served. Check the FLYTIMP log, then retry."
		},
	})
}
