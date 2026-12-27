package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"SCEPProfiles":                 authz.Read,
		"SCEPProfile":                  authz.Read,
		"SCEPRequests":                 authz.Read,
		"CreateSCEPProfile":            authz.ManageEnrollment,
		"UpdateSCEPProfile":            authz.ManageEnrollment,
		"DeleteSCEPProfile":            authz.ManageEnrollment,
		"GrantSCEPProfile":             authz.ManageEnrollment,
		"RevokeSCEPGrant":              authz.ManageEnrollment,
		"RotateSCEPChallenge":          authz.ManageEnrollment,
		"SCEPChallenges":               authz.ManageEnrollment,
		"CreateSCEPChallenge":          authz.ManageEnrollment,
		"RevokeSCEPChallenge":          authz.ManageEnrollment,
		"DecideSCEPRequest":            authz.ManageEnrollment,
		"RecordSCEPRevocation":         authz.ManageEnrollment,
		"ResumeSCEPProfile":            authz.ManageEnrollment,
		"SetSCEPWithoutLabel":          authz.ManageEnrollment,
		"SCEPRegistrationCertificates": authz.ManageEnrollment,
		"ReplaceSCEPIntuneCertificate": authz.ManageEnrollment,
		"CheckSCEPIntune":              authz.ManageEnrollment,
		"ReadSCEPIntuneProfiles":       authz.ManageEnrollment,
		"NewSCEPIntuneMark":            authz.ManageEnrollment,
		"ConfirmSCEPIntuneAssignments": authz.ManageEnrollment,
		"SCEPIntuneReadScript":         authz.ManageEnrollment,
		"ConnectSCEPIntune":            authz.ManageEnrollment,
		"SCEPIntuneScript":             authz.ManageEnrollment,
	})
}
