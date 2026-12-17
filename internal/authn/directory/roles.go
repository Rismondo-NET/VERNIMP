// Package directory evaluates role assignments shared by directory providers.
package directory

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var roleOrder = map[authz.Role]int{authz.Requester: 1, authz.Scoped: 2, authz.Viewer: 3, authz.Operator: 4, authz.Admin: 5}

func Highest(a, b authz.Role) authz.Role {
	if roleOrder[b] > roleOrder[a] {
		return b
	}
	return a
}

type Result struct {
	Role          authz.Role        `json:"role"`
	MatchedGroups []store.GroupRole `json:"matchedGroups"`
}

func Match(mappings []store.GroupRole, includes func(string) bool) Result {
	result := Result{MatchedGroups: []store.GroupRole{}}
	for _, m := range mappings {
		if includes(m.Group) {
			result.MatchedGroups = append(result.MatchedGroups, m)
			result.Role = Highest(result.Role, authz.Role(m.Role))
		}
	}
	return result
}

// Targets holds direct grants only. A tenant administrator is never implicitly
// a platform administrator. Call RoleFor for a known tenant, not for discovery.
type Targets map[string]authz.Role

func (t Targets) RoleFor(target string) authz.Role {
	if target == "" {
		return ""
	}
	if t[store.PlatformTarget] == authz.Admin {
		return authz.Admin
	}
	return t[target]
}

// MatchTargets keeps the provider and claim kind in the key: an app role is
// not a group, even if their values happen to be identical.
func MatchTargets(mappings []store.TenantRoleMapping, facts []store.DirectoryClaim) Targets {
	verified := make(map[store.DirectoryClaim]bool, len(facts))
	for _, c := range facts {
		verified[c] = true
	}
	out := Targets{}
	for _, m := range mappings {
		if verified[m.DirectoryClaim] && m.Target != "" && (m.Target != store.PlatformTarget || m.Role == string(authz.Admin)) {
			out[m.Target] = Highest(out[m.Target], authz.Role(m.Role))
		}
	}
	return out
}

// Validate checks fields common to both providers. Each provider checks its own identifiers.
func Validate(mappings []store.GroupRole) error {
	if len(mappings) > 32 {
		return fmt.Errorf("at most 32 group mappings are allowed")
	}
	for i, m := range mappings {
		name := strings.TrimSpace(m.DisplayName)
		role := authz.Role(m.Role)
		if name == "" || len([]rune(name)) > 100 || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) ||
			!authz.ValidAccountRole(role) {
			return fmt.Errorf("group mapping %d needs a display name of at most 100 characters and a valid role", i+1)
		}
	}
	return nil
}
