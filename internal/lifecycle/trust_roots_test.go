package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{"RootTrust": authz.Read, "ChangeRootTrust": authz.Manage})
}
