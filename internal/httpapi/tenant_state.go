package httpapi

import (
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const stateTenantPath = tenantsPath + "/state"

func (s *Server) changeTenantState(c *call) (int, any, error) {
	if !s.splitEdge() || s.TenantTransition == nil {
		return failed(store.ErrNotFound)
	}
	if c.token == "" || c.tenant.ActiveTenantID == "" || !c.tenant.PlatformAdmin {
		return failed(errForbidden)
	}
	var in struct {
		ID       string `json:"id"`
		Previous string `json:"previousState"`
		State    string `json:"state"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if !tenantRegistryID.MatchString(in.ID) || !(in.Previous == "active" && in.State == "suspended" || in.Previous == "suspended" && in.State == "active") {
		return failed(errBadRequest)
	}
	restart, err := s.Auth.ChangeTenantState(c.r.Context(), c.token, c.tenant.ActiveTenantID, in.ID, in.Previous, in.State, s.TenantTransition)
	switch {
	case errors.Is(err, authn.ErrSession):
		return 401, map[string]string{"error": "sign in required"}, nil
	case errors.Is(err, store.ErrConflict):
		return 409, map[string]string{"error": "The tenant cannot change state now. Reload the tenant list."}, nil
	case err != nil:
		return failed(err)
	}
	return ok(map[string]any{"id": in.ID, "state": in.State, "restartRequired": restart})
}
