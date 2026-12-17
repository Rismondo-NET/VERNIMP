package httpapi

import "strings"

// Fail closed for non-session protocols and operations whose current atomic
// check spans both stores. In particular, never use a stale session/proof
// from a tenant database for a confirmation. Platform health is narrowed
// separately, and platform sign-in has no directory provider in split mode.
func splitRoute(rt route) bool {
	if rt.scope == scopePlatform && rt.via == viaNone {
		switch rt.method + " " + rt.path {
		case "GET /api/v1/health", "GET /api/v1/internal-ca", "GET /api/v1/session", "POST /api/v1/session", "DELETE /api/v1/session", "POST /api/v1/session/switch":
			return true
		}
		return false
	}
	// These protocols have neither a split listener nor split enrollment.
	// Don't let a session provision or operate one through its admin API.
	for _, root := range []string{"/api/v1/hosts", "/api/v1/settings/production-agent-updates", "/api/v1/acme-profiles"} {
		if rt.path == root || strings.HasPrefix(rt.path, root+"/") {
			return false
		}
	}
	_, mixed := crossings[rt.method+" "+rt.path]
	return rt.scope == scopeTenant && rt.via == viaSession && !rt.public && !mixed
}

// A method value closes over the receiver at registration. Rebind the whole
// entry, not just the DB or principal; idempotency and audit use it too.
func (s *Server) sessionRoute(want route) (route, bool) {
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
