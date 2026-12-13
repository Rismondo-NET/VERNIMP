package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"CreateApproval":          authz.Manage,
		"ConfirmStandingApproval": authz.Manage,
		"RevokeApproval":          authz.Manage,
		"ApproverChanged":         authz.Manage,
		"ApprovalsGivenBy":        authz.Manage,
	})
}
