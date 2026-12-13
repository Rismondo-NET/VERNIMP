package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"MonitoringStatus":           authz.Read,
		"SetHeartbeat":               authz.Manage,
		"RotateMetricsToken":         authz.Manage,
		"RevokeMetricsToken":         authz.Manage,
		"SetMetricsCertificateNames": authz.Manage,
	})
}
