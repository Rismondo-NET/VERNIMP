package cause

import "strings"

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

// certificateConsole is the wording of a product that takes its console
// certificate through the API of FLYTIMP. The codes are its own.
type certificateConsole struct {
	name        string
	unsupported string // what to update
	notManaged  string
	noHostname  string // where the host name is set
	changed     string
	actions     string // how to create the credential
	names       string // what else corrects a missing name
	log         string
}

func init() {
	registerCertificateConsole("flytimp", certificateConsole{
		name:        "FLYTIMP",
		unsupported: "Update FLYTIMP to version 0.57.0 or later, then try again.",
		notManaged:  "This FLYTIMP has no HTTPS listener of its own, so it cannot take a certificate. Install the certificate on the system in front of it that serves HTTPS.",
		noHostname:  "FLYTIMP has no Console HTTPS address. Set it in the FLYTIMP settings, then deliver again. Nothing was changed.",
		changed:     "FLYTIMP served a different certificate than the one this delivery was planned to replace. It was not overwritten. Check who changed it, then deliver again.",
		actions:     "Create a credential with platform-certificate:read and platform-certificate:write in FLYTIMP and replace the one stored here.",
		names:       "Add the name to the certificate or correct the Console HTTPS address in FLYTIMP.",
		log:         "Check the FLYTIMP log, then retry.",
	})
}

// registerCertificateConsole registers every code under the prefix of the product.
func registerCertificateConsole(prefix string, p certificateConsole) {
	code := func(flytimp string) string { return prefix + strings.TrimPrefix(flytimp, "flytimp") }
	registerFixedSentences(map[string]string{
		code(FLYTIMPVersionUnsupported):   "This " + p.name + " cannot take its console certificate through the API. " + p.unsupported,
		code(FLYTIMPHTTPSNotManaged):      p.notManaged,
		code(FLYTIMPNotDirect):            "The certificate at this address is not the one " + p.name + " reports, so another system answers in front of it. Use the address of the " + p.name + " listener itself.",
		code(FLYTIMPHostnameNotSet):       p.noHostname,
		code(FLYTIMPCertificateChanged):   p.changed,
		code(FLYTIMPBusy):                 p.name + " is running an update, a restore or a storage operation. Nothing was changed. The delivery waits and tries again.",
		code(FLYTIMPDeploymentRunning):    p.name + " is installing another certificate. Nothing was changed by this delivery. It waits and tries again.",
		code(FLYTIMPInstalling):           p.name + " has accepted the certificate and is still installing it. VERNIMP asks for the result and does not send it again.",
		code(FLYTIMPDeploymentConflict):   p.name + " already used the ID of this delivery for another certificate. Nothing was changed. Retry to deliver under a new ID.",
		code(FLYTIMPCertificateUncertain): p.name + " could neither finish the change nor confirm that the previous certificate is back. Check the certificate on the " + p.name + " server, then retry.",
	})
	registerSentences(map[string]func(Cause, bool) string{
		code(FLYTIMPActionMissing): func(c Cause, _ bool) string {
			s := "The " + p.name + " credential does not allow an action this target needs"
			if a := text(c.Evidence, "action"); a != "" {
				s = "The " + p.name + " credential does not allow the action " + a
			}
			return s + ". " + p.actions
		},
		code(FLYTIMPHostnameMismatch): func(c Cause, _ bool) string {
			s := "The certificate does not cover the host name of the " + p.name + " console"
			if h := text(c.Evidence, "hostname"); h != "" {
				s += " (" + h + ")"
			}
			return s + ". " + p.names + " Nothing was changed."
		},
		code(FLYTIMPCertificateRefused): func(c Cause, _ bool) string {
			s := p.name + " refused the certificate and changed nothing."
			if r := text(c.Evidence, "reason"); r != "" {
				s += " " + p.name + " says: " + r
			}
			return s
		},
		code(FLYTIMPCertificateRestored): func(c Cause, _ bool) string {
			why := p.name + " could not install the certificate"
			switch text(c.Evidence, "code") {
			case "WRITE_FAILED":
				why = p.name + " could not store the certificate"
			case "LISTENER_CHECK_FAILED":
				why = "The " + p.name + " listener did not serve the certificate after the change"
			case "INTERRUPTED":
				why = p.name + " stopped while it was installing the certificate"
			}
			return why + ". It put the previous certificate back and checked that it is served. " + p.log
		},
	})
}
