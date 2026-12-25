package cause

const (
	RouterOSVersionUnsupported  = "routeros_version_unsupported"
	RouterOSRESTOff             = "routeros_rest_off"
	RouterOSPermissionMissing   = "routeros_permission_missing"
	RouterOSPlaceMissing        = "routeros_place_missing"
	RouterOSPlaceOff            = "routeros_place_off"
	RouterOSOtherListener       = "routeros_other_listener"
	RouterOSNeedsRSA            = "routeros_needs_rsa"
	RouterOSImportRefused       = "routeros_import_refused"
	RouterOSImportNotShown      = "routeros_import_not_shown"
	RouterOSFileLeft            = "routeros_file_left"
	RouterOSCertificateUsed     = "routeros_certificate_used"
	RouterOSUseUnread           = "routeros_use_unread"
	RouterOSTooSlow             = "routeros_too_slow"
	RouterOSCertificateRenamed  = "routeros_certificate_renamed"
	RouterOSCertificateReplaced = "routeros_certificate_replaced"
)

func init() {
	registerFixedSentences(map[string]string{
		RouterOSRESTOff:             "The router answers, but its REST API is turned off. Turn on rest-secure under /ip/service/webserver, then retry.",
		RouterOSPermissionMissing:   "The router user lacks a right. Give its group the policies read, write, ftp, api and rest-api, then retry.",
		RouterOSOtherListener:       "The certificate at the address of this system is not the one selected for www-ssl. Check in RouterOS which service listens on this port, and enter the port of www-ssl.",
		RouterOSImportRefused:       "The router did not take the certificate with its key. Look at the certificate topic in the router's log, then retry.",
		RouterOSImportNotShown:      "The router confirmed the import but does not show the certificate. It probably holds another certificate with the same private key. Issue this certificate with a new key, or remove the other one under System → Certificates if nothing uses it. Then retry.",
		RouterOSTooSlow:             "The router answered too slowly to be sure that nothing uses the old certificate, so it stays. If this repeats, check the load of the router and the connection to it, then retry.",
		RouterOSCertificateReplaced: "The old certificate on the router is no longer the one that VERNIMP imported: it was replaced, or its private key is missing. VERNIMP does not remove it. If nothing uses it, remove it under System → Certificates, then retry.",
	})
	registerSentences(map[string]func(Cause, bool) string{
		RouterOSVersionUnsupported: func(c Cause, _ bool) string {
			return "The router runs RouterOS " + text(c.Evidence, "version") + ". Update it to 7.19 or later, then retry. Earlier releases do not send the complete certificate chain."
		},
		RouterOSPlaceMissing: func(c Cause, _ bool) string {
			return "This router has no " + text(c.Evidence, "place") + ". Update RouterOS, or remove the place from this system."
		},
		RouterOSPlaceOff: func(c Cause, _ bool) string {
			return "The listener " + text(c.Evidence, "place") + " is turned off or cannot use its port. Turn it on in RouterOS or give it a free port, or remove the place from this system."
		},
		RouterOSNeedsRSA: func(c Cause, _ bool) string {
			return "The listener " + text(c.Evidence, "place") + " needs a certificate with an RSA key. This one has another key type, and clients could not connect. Issue the certificate with an RSA key, or remove the place from this system."
		},
		RouterOSCertificateUsed: func(c Cause, _ bool) string {
			return "Possible use of the old certificate on the router: " + text(c.Evidence, "place") + ", field " + text(c.Evidence, "field") + ". The certificate stays. Select another certificate there, or take its name out, then retry."
		},
		RouterOSCertificateRenamed: func(c Cause, _ bool) string {
			return "The router holds the old certificate under another name: " + text(c.Evidence, "name") + ". VERNIMP does not remove it there. If nothing uses it, remove it under System → Certificates, then retry."
		},
		RouterOSUseUnread: func(c Cause, _ bool) string {
			return "VERNIMP could not read " + text(c.Evidence, "place") + " on the router, so the old certificate stays. Check that the router answers and that the group of its user has the policy read, then retry."
		},
		RouterOSFileLeft: func(c Cause, _ bool) string {
			return "An import did not finish, and VERNIMP could not delete its file " + text(c.Evidence, "file") + " from the router. A private key in it is encrypted, and its password no longer exists. Delete the file under Files, then retry."
		},
	})
}
