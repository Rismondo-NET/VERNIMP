package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"BackUp":              authz.Manage,
		"CreateBackup":        authz.Manage,
		"ConsoleBackupStatus": authz.Manage,
		"MaintenanceStatus":   authz.Manage,
		"Restore":             authz.Manage,
		"AcknowledgeRestore":  authz.Manage,
	})
}
