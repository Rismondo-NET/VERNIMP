package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"DiscoverySources":      authz.Read,
		"SSHHosts":              authz.Read,
		"EditSSH":               authz.Manage,
		"RunSSH":                authz.Deploy,
		"SetDiscoveryNetworks":  authz.Manage,
		"DiscoveryScanJobs":     authz.Read,
		"SaveDiscoveryScan":     authz.Manage,
		"DeleteDiscoveryScan":   authz.Manage,
		"RunDiscoveryScan":      authz.Deploy,
		"DiscoveryScanRun":      authz.Read,
		"DiscoverySightings":    authz.Read,
		"DiscoverySightingPage": authz.Read,
		"DiscoverySummary":      authz.Read,
		"DiscoverySighting":     authz.Read,
		"DiscoveryManaged":      authz.Read,
		"DiscoveryPolicy":       authz.Read,
		"SetDiscoveryPolicy":    authz.Manage,
		"SaveCTSource":          authz.Manage,
		"CTWatches":             authz.Read,
		"CTFindings":            authz.Read,
		"AcknowledgeCT":         authz.Manage,
		"AcknowledgeSelectedCT": authz.Manage,
		"SaveCTWatch":           authz.Manage,
		"DeleteCTWatch":         authz.Manage,
		"PollCT":                authz.Deploy,
		"ClaimDiscovery":        authz.Manage,
		"ImportDiscoveryKey":    authz.Manage,
		"RemoveDiscoveryDraft":  authz.Manage,
	})
}
