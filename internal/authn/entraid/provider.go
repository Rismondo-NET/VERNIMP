package entraid

import (
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The app roles of the registration.
const (
	RoleViewer   = "VERNIMP.Viewer"
	RoleOperator = "VERNIMP.Operator"
	RoleAdmin    = "VERNIMP.Admin"
)

// Role is the VERNIMP role of a roles claim: the highest of those assigned.
func Role(roles []string) (authz.Role, bool) {
	known := map[string]authz.Role{RoleViewer: authz.Viewer, RoleOperator: authz.Operator, RoleAdmin: authz.Admin}
	var best authz.Role
	for _, r := range roles {
		best = directory.Highest(best, known[r])
	}
	return best, best != ""
}

// ResolveRole combines the enabled sources after the ID token is verified.
func ResolveRole(who Identity, policy store.EntraRoles) (directory.Result, error) {
	if !policy.AppRoles && !policy.GroupMapping {
		return directory.Result{}, Refuse(NoRoleSources)
	}
	var mappings []store.GroupRole
	if policy.GroupMapping {
		if who.GroupsOverage {
			return directory.Result{}, Refuse(GroupOverage)
		}
		if who.Groups == nil {
			return directory.Result{}, Refuse(GroupsMissing)
		}
		mappings = policy.Groups
	}
	groups := make(map[string]bool, len(who.Groups))
	for _, id := range who.Groups {
		groups[strings.ToLower(id)] = true
	}
	result := directory.Match(mappings, func(id string) bool { return groups[id] })
	if policy.AppRoles {
		role, _ := Role(who.Roles)
		result.Role = directory.Highest(result.Role, role)
	}
	return result, nil
}

// ValidError reports whether s has the form of an OAuth error code.
func ValidError(s string) bool { return oauthError.MatchString(s) }

// Diagnostic is the number of the provider's diagnostic in a description, empty
// when there is none. Nothing else of the description is read.
func Diagnostic(description string) string {
	if m := aadsts.FindStringSubmatch(description); m != nil {
		return m[1]
	}
	return ""
}
