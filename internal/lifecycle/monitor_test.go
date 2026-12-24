package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"MonitorEndpoints":          authz.Read,
		"MonitorEndpoint":           authz.Read,
		"MonitorPolicy":             authz.Read,
		"ManualCertificate":         authz.Read,
		"SaveMonitorEndpoint":       authz.Manage,
		"RemoveMonitorEndpoint":     authz.Manage,
		"ProbeMonitorEndpoint":      authz.Deploy,
		"SetMonitorPolicy":          authz.Manage,
		"CreateManualCertificate":   authz.Manage,
		"GenerateManualCSR":         authz.Manage,
		"CancelManualCSR":           authz.Manage,
		"DownloadManualCSR":         authz.Manage,
		"UploadManualCertificate":   authz.Manage,
		"DownloadCertificateBundle": authz.Manage,
	})
}
