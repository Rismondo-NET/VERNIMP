package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"SaveNotificationChannel":   authz.Manage,
		"DeleteNotificationChannel": authz.Manage,
		"SaveNotificationRule":      authz.Manage,
		"DeleteNotificationRule":    authz.Manage,
		"TestNotificationChannel":   authz.Manage,
		"SendOverviewMail":          authz.Manage,
	})
}
