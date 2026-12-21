package httpapi

import (
	"errors"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const tenantSAMLPath = tenantsPath + "/saml"

func (s *Server) splitSAMLReady() bool {
	return s.splitEdge() && s.MigratedConsole && s.SignIn != nil && s.SignIn.Service == s.Auth && s.SplitSAML != nil
}

// Only the bound edge can opt into these routes. The ordinary federation,
// credential management, confirmation and LDAP routes stay closed.
func (s *Server) splitSAMLRoute(rt route) bool {
	if !s.splitSAMLReady() || rt.scope != scopePlatform || rt.via != viaNone {
		return false
	}
	if rt.public {
		return rt.method == http.MethodGet && rt.path == "/api/v1/auth/options" || browserRoutes[rt.method+" "+rt.path]
	}
	return (rt.method == http.MethodPost || rt.method == http.MethodGet) && rt.path == tenantSAMLPath
}

// These identities have no cell account. Never consult a cell for additional
// grants or let a write or an export inherit the effective role.
func (s *Server) allowSplitSAML(c *call, rt route) bool {
	if !s.splitSAMLReady() || c.token == "" || c.tenant.ActiveTenantID == "" || !authn.IsSplitSAMLUser(c.user) || rt.public {
		return false
	}
	if rt.scope == scopePlatform && rt.via == viaNone {
		switch rt.method + " " + rt.path {
		case "GET /api/v1/session", "DELETE /api/v1/session", "POST /api/v1/session/switch":
			return true
		case "GET " + tenantsPath:
			return c.tenant.PlatformAdmin
		}
	}
	// Expanded queries can disclose bindings, destinations and job details.
	return rt.scope == scopeTenant && rt.via == viaSession && rt.action == authz.Read && rt.method == http.MethodGet &&
		(rt.path == "/api/v1/certificates" || rt.path == "/api/v1/certificates/{id}") && c.r.URL.RawQuery == ""
}

func (s *Server) configureTenantSAML(c *call) (int, any, error) {
	if !s.splitSAMLReady() {
		return failed(store.ErrNotFound)
	}
	if c.token == "" || !c.tenant.PlatformAdmin || c.user.External() || s.atRegisteredAddress(c) != nil {
		return failed(errForbidden)
	}
	if c.r.Method == http.MethodGet {
		cfg, err := s.SignIn.Settings(c.r.Context())
		if err != nil {
			return failed(err)
		}
		return ok(map[string]any{"version": cfg.Version, "active": cfg.Active, "callback": s.SignIn.RedirectURI})
	}
	var in struct {
		authn.TenantSAMLConfig
		Password secretField `json:"password"`
	}
	in.ExpectedVersion = -1
	defer func() { in.Password.value.Zero() }()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.ExpectedVersion < 0 || in.Password.value.IsZero() {
		return failed(errBadRequest)
	}
	err := s.SignIn.ConfigureTenantSAML(c.r.Context(), c.token, c.tenant.ActiveTenantID, source(c.r), in.Password.value, in.TenantSAMLConfig)
	if errors.Is(err, store.ErrConflict) {
		return http.StatusConflict, map[string]string{"error": "Check the SAML settings, tenant assignments and current version."}, nil
	}
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"version": in.ExpectedVersion + 1, "active": !in.Disable})
}
