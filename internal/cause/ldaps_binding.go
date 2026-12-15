package cause

// The server refuses an LDAPS pairing whose names cannot work before anything
// is sent to the host: no private key, no import and no selection change.
const (
	// BindingReviewChanged stops a resumed delivery before writing a new plan.
	BindingReviewChanged = "binding_review_changed"
	// LDAPSHostMismatch: the binding names a domain controller other than
	// the enrolled host of its consumer. Evidence: dcFqdn, enrolledHost.
	LDAPSHostMismatch = "binding_ldaps_host_mismatch"
	// LDAPSHostNameUnknown: the enrolled host has no full DNS name to compare
	// the domain controller with. Evidence: dcFqdn, enrolledHost.
	LDAPSHostNameUnknown = "binding_ldaps_host_name_unknown"
	// LDAPSCertificateName: the certificate does not carry the domain
	// controller's exact DNS name. Evidence: dcFqdn, certificateNames, wildcardOnly.
	LDAPSCertificateName = "binding_ldaps_certificate_name_missing"
)

func init() {
	registerSentences(map[string]func(Cause, bool) string{
		BindingReviewChanged: func(Cause, bool) string {
			return "The bindings changed after review. Nothing was written. Check LDAPS again and review all destinations before resuming delivery."
		},
		LDAPSHostMismatch: func(c Cause, _ bool) string {
			return "This LDAPS binding names the domain controller " + text(c.Evidence, "dcFqdn") + ", but its consumer delivers to the enrolled host " +
				text(c.Evidence, "enrolledHost") + ". A domain controller can only receive its own LDAPS certificate, so nothing was sent to the host. " +
				"Remove this binding and add LDAPS again on the consumer of the intended domain controller."
		},
		LDAPSHostNameUnknown: func(c Cause, _ bool) string {
			return "The enrolled host " + text(c.Evidence, "enrolledHost") + " has no full DNS name, so VERNIMP cannot confirm that it is the domain controller " +
				text(c.Evidence, "dcFqdn") + ". Nothing was sent to the host. Enroll the domain controller with its full DNS name, then add LDAPS on its consumer."
		},
		LDAPSCertificateName: func(c Cause, _ bool) string {
			s := "The certificate does not contain the exact DNS name " + text(c.Evidence, "dcFqdn") + ", which Windows requires to use it for LDAPS."
			if wildcard, _ := c.Evidence["wildcardOnly"].(bool); wildcard {
				s += " A wildcard name alone is not enough."
			}
			return s + " Nothing was sent to the host. Add the exact name to the certificate, or choose a certificate that has it."
		},
	})
}
