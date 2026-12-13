package authz

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	TeamRead   = "read"
	TeamManage = "manage"
)

// Team grants apply only to owned resources on explicitly scoped routes.
var teamActionMinimum = map[Action]string{
	Read: TeamRead, Deploy: TeamManage, Manage: TeamManage,
	Issue: TeamManage, ForceRenew: TeamManage, Rollback: TeamManage,
	ManageEnrollment: "", SignCSR: "", Requests: "",
}

func allowsTeamAction(action Action, access string) bool {
	minimum := teamActionMinimum[action]
	return minimum != "" && (access == minimum || access == TeamManage)
}

// Scope carries an optional installation-wide role and grants on named teams.
type Scope struct {
	Global Role
	Teams  []store.TeamGrant
}

// MayUseTeamAction is the coarse route check before an owner is known.
// The operation still needs to call Authorize with its actual owners.
func (s Scope) MayUseTeamAction(action Action) bool {
	if s.Global == Requester {
		return false
	}
	return slices.ContainsFunc(s.Teams, func(grant store.TeamGrant) bool {
		return allowsTeamAction(action, grant.Access)
	})
}

type readScopeKey struct{}

// WithReadScope limits a read request to visible owner teams.
func WithReadScope(ctx context.Context, scope Scope) context.Context {
	return context.WithValue(ctx, readScopeKey{}, scope)
}

// VisibleOwner reports whether a read request may include this owner.
func VisibleOwner(ctx context.Context, owner string) bool {
	scope, limited := ctx.Value(readScopeKey{}).(Scope)
	if !limited {
		return true
	}
	_, err := scope.Authorize(Read, owner)
	return err == nil
}

// ReadableTeams returns the team IDs that limit a read request.
func ReadableTeams(ctx context.Context) ([]string, bool) {
	scope, limited := ctx.Value(readScopeKey{}).(Scope)
	if !limited {
		return nil, false
	}
	teams := make([]string, 0, len(scope.Teams))
	for _, grant := range scope.Teams {
		if VisibleOwner(ctx, grant.TeamID) {
			teams = append(teams, grant.TeamID)
		}
	}
	return teams, true
}

// Authorize checks every owner involved in an operation and returns the team
// used to grant it. A team grant cannot authorize a global operation or move
// certificate material across owner teams.
func (s Scope) Authorize(action Action, owners ...string) (string, error) {
	if Allow(s.Global, action) {
		return "", nil
	}
	if len(owners) == 0 || s.Global == Requester {
		return "", ErrRole
	}
	for _, owner := range owners {
		if owner == "" || action != Read && owner != owners[0] {
			return "", ErrRole
		}
		if !slices.ContainsFunc(s.Teams, func(grant store.TeamGrant) bool {
			return grant.TeamID == owner && allowsTeamAction(action, grant.Access)
		}) {
			return "", ErrRole
		}
	}
	return owners[0], nil
}

// ErrTeamCertificatePolicy refuses names or profiles outside a team's policy.
var ErrTeamCertificatePolicy = errors.New("certificate does not meet the owner team's policy")

// CheckTeamNames applies the same DNS pattern syntax as an issuing CA. A team
// with no patterns cannot create certificates.
func CheckTeamNames(team store.Team, names []string) error {
	if len(team.AllowedNamePatterns) == 0 {
		return fmt.Errorf("%w: the team has no allowed name patterns", ErrTeamCertificatePolicy)
	}
	for _, name := range names {
		if !namepolicy.ValidDNSName(strings.TrimPrefix(name, "*.")) || !slices.ContainsFunc(team.AllowedNamePatterns, func(pattern string) bool {
			return namepolicy.MatchesDNSPattern(name, pattern)
		}) {
			return fmt.Errorf("%w: %q is outside the team's allowed name patterns", ErrTeamCertificatePolicy, name)
		}
	}
	return nil
}

// CheckTeamProfiles allows only profiles explicitly made available to this team.
func CheckTeamProfiles(ctx context.Context, q store.Querier, teamID, caID string, dnsIDs []string) error {
	profiles, err := store.TeamProfileAccess(ctx, q, teamID)
	if err != nil {
		return err
	}
	if !slices.Contains(profiles.CA, caID) {
		return fmt.Errorf("%w: the CA profile is not available to the team", ErrTeamCertificatePolicy)
	}
	for _, id := range dnsIDs {
		if !slices.Contains(profiles.DNS, id) {
			return fmt.Errorf("%w: a DNS profile is not available to the team", ErrTeamCertificatePolicy)
		}
	}
	return nil
}

// CheckTeamConnection refuses a connection that is unavailable to the team.
// The same refusal covers another team's connection and an unknown ID.
func CheckTeamConnection(ctx context.Context, q store.Querier, teamID, profileID string) error {
	teams, err := store.ConnectionTeamIDs(ctx, q, profileID)
	if err != nil {
		return err
	}
	if !slices.Contains(teams, teamID) {
		return ErrRole
	}
	return nil
}
