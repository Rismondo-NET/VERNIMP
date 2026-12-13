package reports

import "time"

const (
	StateValid         = "valid"
	StateRenewalDue    = "renewal_due"
	StateExpired       = "expired"
	StateRevoked       = "revoked"
	StateNotIssued     = "not_issued"
	StatePaused        = "paused"
	StateClientRenewed = "client_renewed"
)

// CertificateState describes the certificate lifecycle. Open work such as
// approval requests, delivery failures and CSR signing is reported separately.
func CertificateState(now time.Time, expiry, renewal *time.Time, paused, clientRenewed, revoked bool) string {
	switch {
	case revoked:
		return StateRevoked
	case expiry != nil && !now.Before(*expiry):
		return StateExpired
	case clientRenewed && expiry == nil:
		return StateNotIssued
	case clientRenewed:
		return StateClientRenewed
	case paused:
		return StatePaused
	case expiry == nil:
		return StateNotIssued
	case renewal != nil && !now.Before(*renewal):
		return StateRenewalDue
	default:
		return StateValid
	}
}
