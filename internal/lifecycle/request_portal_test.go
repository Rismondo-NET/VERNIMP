package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"SubmitCertificateRequest":  authz.Requests,
		"CertificateRequests":       authz.Requests,
		"RecentCertificateRequests": authz.Requests,
		"CertificateRequest":        authz.Requests,
		"WaitingRequests":           authz.Requests,
		"ReviewCertificateRequest":  authz.Requests,
		"RequestOptions":            authz.Requests,
		"AccessPolicy":              authz.Manage,
		"WindowsDestinationPolicy":  authz.Manage,
		"ChangeAccessPolicy":        authz.Manage,
	})
}
