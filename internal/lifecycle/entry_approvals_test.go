package lifecycle

import "github.com/Rismondo-NET/VERNIMP/internal/authz"

func init() {
	registerActionRoles(map[string]authz.Action{
		"CreateApproval":          authz.Manage,
		"ConfirmStandingApproval": authz.Manage,
		"RevokeApproval":          authz.Manage,
		"ApproverChanged":         authz.Manage,
		"OwnAccessChanged":        authz.Read, // follows the platform; the person changes nothing
		"ApprovalsGivenBy":        authz.Manage,
	})
}
