package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{"SaveADCSProfile": authz.Manage, "RecoverADCSRequest": authz.ForceRenew,
		"ADCSRevocationList": authz.Manage, "SetADCSRevocationList": authz.Manage, "UploadADCSRevocationList": authz.Manage,
		"ReadADCSDirectory": authz.Manage, "ADCSDirectory": authz.Manage})
}
