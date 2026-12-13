package cause

const (
	CRLPublicationFailed       = "crl_publication_failed"
	CRLRestoreHold             = "issuing_ca_crl_restore_hold"
	IssuingCAExpiring          = "issuing_ca_expiring"
	IssuingCAExpiryCheckFailed = "issuing_ca_expiry_check_failed"
	IssuingCARetired           = "issuing_ca_retired"
	IssuingCATrustChanged      = "issuing_ca_trust_changed"
)

func init() {
	registerSentences(map[string]func(Cause, bool) string{
		IssuingCAExpiring: func(c Cause, _ bool) string {
			ev := c.Evidence
			return "The chain for issuing CA " + text(ev, "caName") + " expires at " + text(ev, "notAfter") + ". Renew the CA before signing more certificates."
		},
	})
}
