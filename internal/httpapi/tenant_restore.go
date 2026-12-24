package httpapi

import (
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const restoreTenantPath = tenantsPath + "/restore"

func (s *Server) restoreTenant(c *call) (int, any, error) {
	if !s.splitEdge() || s.TenantRestore == nil {
		return failed(store.ErrNotFound)
	}
	if c.token == "" || c.tenant.ActiveTenantID == "" || !c.tenant.PlatformAdmin {
		return failed(errForbidden)
	}
	var in struct {
		ID        string `json:"id"`
		Operation string `json:"operation"`
		Point     string `json:"pointId"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if !tenantRegistryID.MatchString(in.ID) || in.ID == c.tenant.ActiveTenantID || !(in.Operation == "checkpoint" && in.Point == "" || in.Operation == "restore" && in.Point != "" && len(in.Point) <= 128) {
		return failed(errBadRequest)
	}
	if err := s.restoreReviewed(c); err != nil {
		return failed(err)
	}
	point, err := s.TenantRestore(c.r.Context(), c.token, c.tenant.ActiveTenantID, in.ID, in.Operation, in.Point)
	switch {
	case errors.Is(err, authn.ErrSession):
		return 401, map[string]string{"error": "sign in required"}, nil
	case errors.Is(err, authz.ErrRole):
		return failed(errForbidden)
	case errors.Is(err, store.ErrConflict):
		return 409, map[string]string{"error": "No current recovery point or tenant unavailable. Check tenant history before taking further action."}, nil
	case err != nil:
		return 503, map[string]string{"error": "Recovery outcome unknown. Check tenant history and quarantine. Do not retry."}, nil
	}
	return ok(map[string]any{"id": in.ID, "pointId": point, "restored": in.Operation == "restore", "warning": "Local records cannot detect a rollback of the entire VM or container. Keep recovery records outside snapshots for independent protection."})
}
