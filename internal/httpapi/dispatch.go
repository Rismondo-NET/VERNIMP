package httpapi

import (
	"context"
	"net/http"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (s *Server) splitEdge() bool {
	return s.SessionCell != nil && s.CellID == "" && s.Auth != nil && s.Auth.PlatformOnly()
}

// entryCell accepts only a digest derived by a protocol handler. This lookup
// never substitutes for checking the credential or object in the returned cell.
func (s *Server) entryCell(ctx context.Context, kind string, digest [32]byte) *Server {
	if !s.splitEdge() {
		return nil
	}
	id, err := store.LookupTenantRoute(ctx, s.platformDB(), kind, digest)
	if err != nil || id == "" {
		return nil
	}
	cell := s.SessionCell(ctx, id)
	if cell == nil || cell.CellID != id || cell.Auth != s.Auth || cell.SessionCell != nil || cell.Service == nil {
		return nil
	}
	return cell
}

// Host routes are open to a session in split mode but stay closed to MCP: no
// host tool was reviewed for a token that is bound to a cell.
func splitMCPRead(rt route) bool {
	return rt.scope == scopeTenant && rt.method == http.MethodGet && rt.action == authz.Read && !agentAdminPath(rt.path) && splitRoute(rt)
}

func (s *Server) internalMCPRead(w http.ResponseWriter, r *http.Request, rt route) bool {
	_, internal := w.(*mcpResponse)
	_, authenticated := mcpCaller(r)
	return internal && authenticated && s.CellID != "" && s.SessionCell == nil && r.Method == rt.method && splitMCPRead(rt)
}

// Fail closed for non-session protocols and operations whose current atomic
// check spans both stores and has no reviewed handoff (tenantHandled). Never
// use a session or proof from a tenant database for a confirmation. Platform health is narrowed
// separately. The sign-in with Microsoft has its own checks (convertedRoute).
func splitRoute(rt route) bool {
	if rt.scope == scopePlatform && rt.via == viaNone {
		if installationRoute(rt) || serverSettingsRoute(rt) || tenantControlRoute(rt) { // all admit platform administrators only
			return !rt.public
		}
		switch rt.method + " " + rt.path {
		case "GET " + tenantsPath, "POST " + createTenantPath, "POST " + renameTenantPath, "POST " + retentionTenantPath, "POST " + stateTenantPath, "POST " + networksTenantPath, "POST " + reviewNetworksTenantPath, "POST " + restoreTenantPath:
			return !rt.public
		case "GET /api/v1/users", "POST /api/v1/users", "POST /api/v1/users/{id}/reset-password", "POST /api/v1/users/{id}/role",
			"POST /api/v1/users/{id}/retire", "POST /api/v1/users/{id}/delete", "POST /api/v1/users/{id}/disable", "POST /api/v1/users/{id}/enable", "POST /api/v1/session/password": // accounts with a role in the session's tenant (tenant_accounts.go)
			return !rt.public
		case "GET " + agentPackagePath: // the same public release for every tenant; agentPackage binds the tenant
			return !rt.public
		case "GET " + ldapSignInRoot + "/config", "PUT " + ldapSignInRoot + "/config", "POST " + ldapSignInRoot + "/test",
			"POST " + ldapSignInRoot + "/activate", "POST " + ldapSignInRoot + "/deactivate", "POST " + ldapSignInRoot + "/remove",
			"GET " + tenantLDAPRoot + "/config", "PUT " + tenantLDAPRoot + "/config", "POST " + tenantLDAPRoot + "/test",
			"POST " + tenantLDAPRoot + "/activate", "POST " + tenantLDAPRoot + "/deactivate", "POST " + tenantLDAPRoot + "/remove": // authn.LDAPAdmin checks who may change which directory
			return !rt.public
		case "GET /api/v1/auth/options": // the password form needs it; the directory part has its own check
			return true
		case "GET /api/v1/health", "GET /api/v1/internal-ca", "GET /api/v1/session", "POST /api/v1/session", "DELETE /api/v1/session", "POST /api/v1/session/switch", "POST " + recoverPath:
			return true
		}
		return false
	}
	// Agents: only the device handoff and reviewed session handlers. The
	// three CA crossings use the installation authority, not a cell CA.
	if rt.scope == scopeTenant && rt.via == viaDeviceCode && rt.public && rt.method == "POST" {
		return rt.path == "/api/v1/device-requests" || rt.path == "/api/v1/device-requests/options"
	}
	if agentAdminPath(rt.path) {
		if rt.scope != scopeTenant || rt.via != viaSession || rt.public {
			return false
		}
		switch rt.method + " " + rt.path {
		case "GET /api/v1/hosts", "GET /api/v1/hosts/{id}", "GET /api/v1/hosts/{id}/inventory",
			"GET /api/v1/hosts/{id}/adcs-directory", "POST /api/v1/hosts/{id}/adcs-directory",
			"POST /api/v1/hosts/enrolments", "POST /api/v1/hosts/{id}/confirm", "POST /api/v1/hosts/{id}/reject",
			"POST /api/v1/hosts/{id}/revoke", "POST /api/v1/hosts/{id}/delete", "POST /api/v1/hosts/{id}/reinstate",
			"GET /api/v1/hosts/enrollment-codes", "POST /api/v1/hosts/enrollment-codes",
			"DELETE /api/v1/hosts/enrollment-codes/{id}", "DELETE /api/v1/hosts/enrollment-codes/{id}/record",
			"POST /api/v1/hosts/{id}/inspect", "POST /api/v1/hosts/{id}/mode", "POST /api/v1/hosts/{id}/windows-roles",
			"POST /api/v1/hosts/{id}/pkcs12-passwords", "PUT /api/v1/hosts/{id}/display-name", "PUT /api/v1/hosts/{id}/certificates-elsewhere",
			"POST /api/v1/hosts/{id}/agent-update-policy", "POST /api/v1/hosts/{id}/agent-update",
			"POST /api/v1/hosts/automatic-agent-updates", "GET /api/v1/settings/production-agent-updates",
			"POST /api/v1/settings/production-agent-updates", "POST /api/v1/settings/production-agent-updates/clear-halt",
			"POST /api/v1/settings/production-agent-updates/release-slot":
			return true
		}
		return false
	}
	// Metrics credentials belong to the provider, never to a tenant session.
	for _, root := range []string{"/api/v1/settings/metrics", "/api/v1/settings/metrics-token"} {
		if rt.path == root || strings.HasPrefix(rt.path, root+"/") {
			return false
		}
	}
	key := rt.method + " " + rt.path
	_, mixed := crossings[key]
	return rt.scope == scopeTenant && rt.via == viaSession && !rt.public && (!mixed || tenantHandled[key] != "")
}

func agentAdminPath(path string) bool {
	return path == "/api/v1/hosts" || strings.HasPrefix(path, "/api/v1/hosts/") || path == "/api/v1/settings/production-agent-updates" || strings.HasPrefix(path, "/api/v1/settings/production-agent-updates/")
}

// A method value closes over the receiver at registration. Rebind the whole
// entry, not just the DB or principal; idempotency and audit use it too.
func (s *Server) sessionRoute(want route) (route, bool) {
	if agentAdminPath(want.path) && s.WorkerPort == "" {
		var closed route
		return closed, false
	}
	s.boundOnce.Do(func() {
		s.bound = make(map[string]route)
		for _, rt := range s.routes() {
			if rt.scope == scopeTenant && splitRoute(rt) {
				s.bound[rt.method+" "+rt.path] = rt
			}
		}
	})
	rt, ok := s.bound[want.method+" "+want.path]
	return rt, ok && rt.action == want.action && rt.via == want.via && rt.scope == want.scope
}
