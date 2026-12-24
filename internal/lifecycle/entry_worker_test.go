package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"ListWorkerHosts":              authz.Read,
		"CreateWorkerEnrolment":        authz.Manage,
		"AdoptWorkerHost":              authz.Manage,
		"WorkerBulkCodes":              authz.Manage,
		"CreateWorkerBulkCode":         authz.Manage,
		"RevokeWorkerBulkCode":         authz.Manage,
		"DeleteWorkerBulkCode":         authz.Manage,
		"StoreWorkerLinuxPassword":     authz.Manage,
		"ConfirmWorkerHost":            authz.Manage,
		"ReinstateWorkerHost":          authz.Manage,
		"RejectWorkerHost":             authz.Manage,
		"RevokeWorkerHost":             authz.Manage,
		"DeleteWorkerHost":             authz.Manage,
		"GetWorkerHost":                authz.Read,
		"WorkerInventory":              authz.Read,
		"InspectWorkerHost":            authz.Deploy,
		"RenameWorkerHost":             authz.Manage,
		"SetHostCertificatesElsewhere": authz.Manage,
		"SetWorkerHostRoles":           authz.Manage,
		"SetWorkerHostMode":            authz.Deploy,
		"WorkerRequest":                authz.Action("worker_channel"), // no console role is accepted
	})
}
