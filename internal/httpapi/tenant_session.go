package httpapi

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TenantHeader is an assertion about a rendered page, never a routing input.
const TenantHeader = "X-VERNIMP-Tenant"

func (s *Server) checkTenantTab(c *call, rt route) bool {
	values := c.r.Header.Values(TenantHeader)
	// Only the initial session read (also after a directory redirect) can
	// discover the active tenant without already knowing it.
	bootstrap := rt.method == http.MethodGet && rt.path == "/api/v1/session" && len(values) == 0
	if !bootstrap && (len(values) != 1 || values[0] != c.tenant.ActiveTenantID) {
		s.record(c.r, c.user.ID, http.StatusConflict)
		writeJSON(c.w, http.StatusConflict, map[string]string{"code": "tenant_changed", "error": "This tab shows another tenant. Reload the page."})
		return false
	}
	if s.SessionCell != nil {
		return true
	} // splitRoute limits platform routes; listTenants checks the platform grant.
	// No tenant dispatch until the edge can verify a second cell. Even some
	// platform handlers read cell data. Only session operations are independent.
	if rt.scope == scopePlatform && (rt.path == "/api/v1/session" || rt.path == "/api/v1/session/switch") {
		return true
	}
	if !c.tenant.Projected || s.Service == nil || !s.Auth.CombinedWith(s.Service.DB) {
		s.deny(c.w, c.r, c.user.ID, http.StatusNotFound, "not found")
		return false
	}
	// A member can change their own password and inspect their own bound
	// sign-in flow (including a tenant approval); neither manages the platform.
	if rt.scope == scopePlatform && !c.tenant.PlatformAdmin && rt.path != "/api/v1/session/password" && rt.path != "/api/v1/auth/flows/{id}" {
		s.deny(c.w, c.r, c.user.ID, http.StatusForbidden, errForbidden.Error())
		return false
	}
	return true
}

func (s *Server) switchTenant(c *call) (int, any, error) {
	if c.tenant.ActiveTenantID == "" || c.token == "" {
		return failed(store.ErrNotFound)
	}
	var in struct {
		TenantID string `json:"tenantId"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if s.SessionCell != nil {
		if !slices.Contains(c.tenant.TenantIDs, in.TenantID) {
			return failed(store.ErrNotFound)
		}
		if s.SessionCell(c.r.Context(), in.TenantID) == nil {
			return s.tenantUnavailable(c, in.TenantID)
		}
	}
	next, err := s.Auth.SwitchTenant(c.r.Context(), c.token, c.tenant.ActiveTenantID, in.TenantID)
	if errors.Is(err, authn.ErrSession) {
		return http.StatusUnauthorized, map[string]string{"error": "sign in required"}, nil
	}
	if err != nil {
		return failed(err)
	}
	setSessionCookie(c, next.Token)
	return ok(s.sessionView(c.r.Context(), next.User, next.Token, next.TenantSession))
}

type sessionTenant struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// sessionTenants reads the current names, so that a renamed tenant shows
// without a new sign-in. It never names a tenant the person may not enter.
func (s *Server) sessionTenants(ctx context.Context, tenant authn.TenantSession) []sessionTenant {
	if tenant.ActiveTenantID == "" || s.Auth == nil {
		return nil
	}
	rows, err := store.ListTenants(ctx, s.platformDB())
	if err != nil {
		s.Log.Error("cannot read the names of the tenants") // a sign-in must not fail on it
		return nil
	}
	out := make([]sessionTenant, 0, len(tenant.TenantIDs))
	for _, row := range rows {
		if row.Name != "" && slices.Contains(tenant.TenantIDs, row.ID) {
			out = append(out, sessionTenant{row.ID, row.Name})
		}
	}
	return out
}
