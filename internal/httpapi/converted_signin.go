package httpapi

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
)

// convertedReady is true on the bound edge of a converted multi-user
// installation whose Entra sign-in is active. It selects routes only; every
// grant is still resolved by authn from the verified answer.
func (s *Server) convertedReady(ctx context.Context) bool {
	return s.splitEdge() && s.MigratedConsole && s.SignIn != nil && s.SignIn.Service == s.Auth && s.ConvertedSignIn != nil &&
		s.SignIn.ConvertedDirectory(ctx)
}

// Only the two browser routes and the Microsoft confirmation of a tenant's
// action open; the federation administration and
// LDAP routes stay closed on the edge.
func (s *Server) convertedRoute(ctx context.Context, rt route) bool {
	if rt.scope != scopePlatform || rt.via != viaNone {
		return false
	}
	if key := rt.method + " " + rt.path; !rt.public {
		return (key == "GET /api/v1/auth/flows/{id}" || key == "POST /api/v1/auth/reauth") && s.convertedReady(ctx)
	}
	return browserRoutes[rt.method+" "+rt.path] && s.convertedReady(ctx)
}

// A converted directory account signs in with a cookie session only, never
// MCP, and never as a platform SAML guest or an LDAP account.
func (s *Server) allowConverted(c *call) bool {
	return c.token != "" && c.tenant.ActiveTenantID != "" && !authn.IsSplitSAMLUser(c.user) &&
		authn.UserSource(c.user) == authn.SourceDirectory && s.convertedReady(c.r.Context())
}
