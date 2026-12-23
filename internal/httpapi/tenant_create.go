package httpapi

import (
	"errors"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const createTenantPath = tenantsPath + "/create"

func (s *Server) createTenant(c *call) (int, any, error) {
	if !s.splitEdge() || s.PrepareTenant == nil {
		return failed(store.ErrNotFound)
	}
	if c.token == "" || c.tenant.ActiveTenantID == "" || !c.tenant.PlatformAdmin {
		return failed(errForbidden)
	}
	var in struct {
		Name  string `json:"name"`
		Admin string `json:"adminUsername"`
		Days  *int   `json:"backupRetentionDays"`
		// Networks are optional. Revision is that of their review.
		Revision string `json:"networksRevision"`
		tenantNetworks
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if !tenantDisplayName.MatchString(in.Name) || strings.TrimSpace(in.Name) != in.Name || in.Admin == "" || in.Days == nil || *in.Days < 0 || *in.Days > 36500 {
		return failed(errBadRequest)
	}
	networks, err := in.assignment()
	if err != nil {
		return failed(err)
	}
	if len(networks.Networks) > 0 && in.Revision == "" {
		return failed(errBadRequest)
	}
	if err := s.restoreReviewed(c); err != nil {
		return failed(err)
	}
	var row store.Tenant
	created := false
	err = s.createAssigned(c.r.Context(), in.Revision, networks, func() error {
		created = true
		var err error
		row, err = s.Auth.CreateTenant(c.r.Context(), c.token, c.tenant.ActiveTenantID, in.Name, in.Admin, *in.Days, networks, s.PrepareTenant)
		return err
	})
	if !created {
		if status, body := networkRefusal(err); status != 0 {
			return status, body, nil
		}
	}
	switch {
	case errors.Is(err, lifecycle.ErrConflict): // Another tenant has a network.
		return failed(err)
	case errors.Is(err, authn.ErrSession):
		return 401, map[string]string{"error": "sign in required"}, nil
	case errors.Is(err, store.ErrConflict):
		return 409, map[string]string{"error": "The name is in use or the local administrator is unavailable. Check the registry and account."}, nil
	case err != nil:
		return failed(err)
	}
	return 201, map[string]any{"id": row.ID, "name": row.Name, "state": row.State, "backupRetentionDays": row.BackupRetentionDays, "restartRequired": false}, nil
}
