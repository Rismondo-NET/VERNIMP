package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"Rollback":               authz.Rollback,
		"Redeploy":               authz.Deploy,
		"RedeployAcknowledged":   authz.Deploy,
		"Preview":                authz.Deploy,
		"ImportOnly":             authz.Manage,
		"CreateConsumer":         authz.Manage,
		"CreateBinding":          authz.Manage,
		"SetPaused":              authz.Manage,
		"SetCertificateArchived": authz.Manage,
		"SetBindingEndpoints":    authz.Manage,
		"ProbeBinding":           authz.Deploy,
		"RemoveBinding":          authz.Manage,
		"ClearAlerts":            authz.Read,
	})
}
