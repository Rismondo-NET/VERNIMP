package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"SaveReportProvider":   authz.Manage,
		"SaveCustomerReport":   authz.Manage,
		"SendCustomerReport":   authz.Manage,
		"DeleteCustomerReport": authz.Manage,
		"SaveReportNote":       authz.Manage,
		"SetReportRetention":   authz.Manage,
	})
}
