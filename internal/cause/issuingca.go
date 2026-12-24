package cause

const (
	// CAReissueWaits is the alert of a replacement of many certificates that needs a person.
	CAReissueWaits             = "ca_reissue_waits"
	CAEnvironmentRequired      = "ca_environment_required"
	CRLPublicationFailed       = "crl_publication_failed"
	CRLRestoreHold             = "issuing_ca_crl_restore_hold"
	IssuingCAExpiring          = "issuing_ca_expiring"
	IssuingCAExpiryCheckFailed = "issuing_ca_expiry_check_failed"
	IssuingCARetired           = "issuing_ca_retired"
	IssuingCATrustChanged      = "issuing_ca_trust_changed"
)

func init() {
	registerSentences(map[string]func(Cause, bool) string{
		CAEnvironmentRequired: func(c Cause, _ bool) string {
			if env := text(c.Evidence, "environment"); env != "production" {
				return "The root certificate belongs to the " + env + " environment on this server. Choose " + env + " or production."
			}
			return "This CA counts as production, because its root certificate is not listed as a lab or staging root on this server. Choose production."
		},
		CAReissueWaits: func(c Cause, _ bool) string {
			state := " waits for an administrator. "
			if text(c.Evidence, "reissueState") == "paused" {
				state = " is paused. "
			}
			what := "The replacement of selected certificates"
			if ca := text(c.Evidence, "caProfile"); ca != "" {
				what = "The replacement of the certificates of " + ca
			}
			return what + state + text(c.Evidence, "waits")
		},
		IssuingCAExpiring: func(c Cause, _ bool) string {
			ev := c.Evidence
			return "The chain for issuing CA " + text(ev, "caName") + " expires at " + text(ev, "notAfter") + ". Renew the CA before signing more certificates."
		},
	})
}
