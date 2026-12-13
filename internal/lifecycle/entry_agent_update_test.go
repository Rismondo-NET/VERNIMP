package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"ConsoleAddress":                  authz.Manage,
		"SetConsoleAddress":               authz.Manage,
		"AgentPackages":                   authz.Manage,
		"WorkerAgentUpdates":              authz.Read,
		"SetWorkerAgentUpdatePolicy":      authz.Manage,
		"SetAutomaticAgentUpdates":        authz.Manage,
		"QueueWorkerAgentUpdate":          authz.Manage,
		"ProductionAgentUpdateSettings":   authz.Read,
		"SetProductionAgentUpdatePolicy":  authz.Manage,
		"ClearProductionAgentReleaseHalt": authz.Manage,
		"ReleaseProductionAgentSlot":      authz.Manage,
	})
}
