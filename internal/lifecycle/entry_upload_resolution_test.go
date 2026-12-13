package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{"ResolveUpload": authz.Manage, "CheckUploadAvailable": authz.Manage})
}
