package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"CheckUpdate":   authz.Manage,
		"DismissUpdate": authz.Manage,
		"UpdatePolicy":  authz.Manage,
		"RequestUpdate": authz.Manage,
	})
}
