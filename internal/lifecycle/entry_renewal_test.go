package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"RevokeACMEVersion": authz.Manage,
		"ReportLeakedKey":   authz.Manage,
		"WithdrawLeakedKey": authz.Manage,

		"CheckCAA":        authz.Read,
		"CachedCAA":       authz.Read,
		"RefreshCAA":      authz.Deploy,
		"Issue":           authz.Issue,
		"ForceRenew":      authz.ForceRenew,
		"Reissue":         authz.ForceRenew,
		"CreateCAProfile": authz.Manage,
		"ResetCAProfile":  authz.Manage,
		"SetCAProfileEAB": authz.Manage,
		"CACatalogue":     authz.Read,
	})
}
