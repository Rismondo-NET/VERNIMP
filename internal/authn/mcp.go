package authn

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var ErrMCPReverification = errors.New("sign in to the console once to keep your MCP tokens working")

type mcpTeamsKey struct{}

// WithMCPTeamGrants records the effective grants checked by the transport so
// approval admission can detect a change before spending a grant.
func WithMCPTeamGrants(ctx context.Context, grants []store.TeamGrant) context.Context {
	return context.WithValue(ctx, mcpTeamsKey{}, grants)
}

func accountSignInPolicy(ctx context.Context, q store.Querier, u store.User) (bool, int, error) {
	if u.Disabled || !authz.ValidAccountRole(authz.Role(u.Role)) {
		return false, 0, nil
	}
	if u.External() {
		if err := checkProjection(ctx, q, u); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return false, 0, nil
			}
			return false, 0, err
		}
	}
	if UserSource(u) == SourceLDAP {
		return store.GetLDAPSessionPolicy(ctx, q)
	}
	settings, err := signInSettings(ctx, q)
	if err != nil {
		return false, 0, err
	}
	if u.External() {
		return settings.Active && u.IDPTenant == settings.TenantID, settings.SessionMinutes, nil
	}
	allowed, err := localPolicy(ctx, q, u, localRestricted(settings))
	return allowed, 0, err
}

// CheckMCPAccount applies the current console sign-in policy and the directory
// role verification window to an already authenticated cell credential.
// The transport supplies the platform reader. Approval admission must pass
// its combined write transaction to recheck that policy at commit time.
func CheckMCPAccount(ctx context.Context, platform store.Querier, p store.MCPIdentity, days int, now time.Time) error {
	if grants, ok := ctx.Value(mcpTeamsKey{}).([]store.TeamGrant); ok && !slices.Equal(grants, p.User.TeamGrants) {
		return ErrSession
	}
	allowed, _, err := accountSignInPolicy(ctx, platform, p.User)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrSession
	}
	if p.User.External() && !now.Before(store.MCPDirectoryDeadline(p.DirectoryVerified, now, days)) {
		return ErrMCPReverification
	}
	return nil
}
