package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"ACMEProfiles":           authz.Read,
		"ACMEAccounts":           authz.Read,
		"ACMEOrders":             authz.Read,
		"ACMEAccountPage":        authz.Read,
		"ACMEOrderPage":          authz.Read,
		"DownloadCSR":            authz.Read,
		"CSRRequest":             authz.Read,
		"CreateACMEProfile":      authz.ManageEnrollment,
		"PreviewCertManager":     authz.ManageEnrollment,
		"ActivateACMEProfile":    authz.ManageEnrollment,
		"ACMEKeys":               authz.ManageEnrollment,
		"CreateACMEKey":          authz.ManageEnrollment,
		"RevokeACMEKey":          authz.ManageEnrollment,
		"DeactivateACMEAccount":  authz.ManageEnrollment,
		"RenewACMEGrant":         authz.ManageEnrollment,
		"ResumeDeviceEnrollment": authz.ManageEnrollment,
		"PrepareCSR":             authz.SignCSR,
		"SignCSR":                authz.SignCSR,
	})
}
