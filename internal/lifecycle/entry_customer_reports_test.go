package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"SaveReportProvider":      authz.Manage,
		"SaveCustomerReport":      authz.Manage,
		"SendCustomerReportAgain": authz.Manage,
		"DeleteCustomerReport":    authz.Manage,
		"TestCustomerReport":      authz.Manage,
	})
}
