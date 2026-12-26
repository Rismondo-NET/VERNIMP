package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"CreateIssuingRoot":            authz.Manage,
		"ActivateIssuingRoot":          authz.Manage,
		"GetIssuingCA":                 authz.Read,
		"PrepareIssuingRootActivation": authz.Manage,
		"RetryIssuingCRL":              authz.Manage,
		"CreateIssuingSubordinate":     authz.Manage,
		"IssuingCACSR":                 authz.Read,
		"PutIssuingCACertificate":      authz.Manage,
		"DiscardIssuingCADraft":        authz.Manage,
		"ReviewIssuingCADraft":         authz.Manage,
		"RenewIssuingCA":               authz.Manage,
		"TestIssuingAddresses":         authz.Manage,
		"ListIssuingRevocations":       authz.Read,
		"RevokeIssuingVersion":         authz.Manage,
		"GetCAPolicy":                  authz.Read,
		"ReviewCAPolicy":               authz.Manage,
		"ChangeCAPolicy":               authz.Manage,
	})
}
