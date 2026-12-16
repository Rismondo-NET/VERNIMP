package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"SaveTeam":                      authz.Manage,
		"SetOwnerTeam":                  authz.Manage,
		"SetConnectionTeams":            authz.Manage,
		"SetPolicy":                     authz.Manage,
		"CreateCertificate":             authz.Manage,
		"AssignCertificateTemplates":    authz.Manage,
		"EnableCATemplateLogon":         authz.Manage,
		"DeleteCertificateTemplate":     authz.Manage,
		"GetCertificateTemplate":        authz.Read,
		"ListCertificateTemplates":      authz.Read,
		"SaveCertificateTemplate":       authz.Manage,
		"CreateDNSProfile":              authz.Manage,
		"SetDNSZones":                   authz.Manage,
		"DeleteDNSProfile":              authz.Manage,
		"UpdateCAProfile":               authz.Manage,
		"TestCAProfile":                 authz.Manage,
		"DeleteCAProfile":               authz.Manage,
		"IssuanceSettings":              authz.Manage,
		"SaveIssuanceSettings":          authz.Manage,
		"SetDNSCredential":              authz.Manage,
		"TestDNSProfile":                authz.Manage,
		"AcknowledgeDNSTestCleanup":     authz.Manage,
		"CreateConnectionProfile":       authz.Manage,
		"InspectConnectionCertificate":  authz.Manage,
		"DeviceAddresses":               authz.Manage,
		"CheckDeviceAddress":            authz.Manage,
		"ChangeDeviceAddresses":         authz.Manage,
		"UpdateConnectionProfile":       authz.Manage,
		"DeleteConnectionProfile":       authz.Manage,
		"SetConnectionCredential":       authz.Manage,
		"ReplaceConnectionPins":         authz.Manage,
		"ConnectionInventory":           authz.Manage,
		"PrepareConnectionCertificate":  authz.Manage,
		"ActivateConnectionCertificate": authz.Manage,
		"TestConnectionCertificate":     authz.Manage,
		"DiscardConnectionCertificate":  authz.Manage,
	})
}
