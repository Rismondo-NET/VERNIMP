package httpapi

import (
	"errors"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const tenantsPath = "/api/v1/tenants"
const renameTenantPath = tenantsPath + "/rename"
const retentionTenantPath = tenantsPath + "/retention"

// Match the cell ID alphabet. Names are bounded display text, never markup,
// control characters or a substitute for a missing registry identity.
var tenantRegistryID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
var tenantDisplayName = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N}\p{M} ._&'()-]{0,127}$`)

const damagedNetworks = "The saved networks of this tenant are damaged, so none is in force. Assign its networks again. If the tenant is closed, restart the service afterwards."

type tenantView struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	State               string `json:"state"`
	BackupRetentionDays int    `json:"backupRetentionDays"`
	IsDefault           bool   `json:"isDefault"`
	// ClosedReason says why the service did not open the tenant's database.
	ClosedReason string `json:"closedReason,omitempty"`
	// Assigned is what the tenant may use at private addresses. The default
	// tenant has none: it uses the addresses of the installation.
	*tenantNetworks
	// NetworksFault says that the saved networks are damaged. None is listed.
	NetworksFault string `json:"networksFault,omitempty"`
	// AssignmentRevision names these networks for the review of a change.
	AssignmentRevision string `json:"assignmentRevision,omitempty"`
}

func (s *Server) listTenants(c *call) (int, any, error) {
	if !s.splitEdge() {
		return failed(store.ErrNotFound)
	}
	// AuthenticateSession resolves the current platform grant separately
	// from the role in the active tenant. Neither a team nor a token suffices.
	if c.token == "" || c.tenant.ActiveTenantID == "" || !c.tenant.PlatformAdmin {
		return failed(errForbidden)
	}
	rows, err := store.ListTenants(c.r.Context(), s.platformDB())
	if err != nil {
		return failed(errors.New("cannot read tenant registry"))
	}
	closed, err := closedTenants(c.r.Context(), s.platformDB())
	if err != nil {
		return failed(errors.New("cannot read tenant registry"))
	}
	assigned := map[string]lifecycle.SavedTenantNetworks{}
	for _, row := range rows {
		if row.Default || row.State == "deleted" {
			continue
		}
		if assigned[row.ID], err = lifecycle.ReadTenantNetworks(c.r.Context(), s.platformDB(), row.ID); err != nil {
			return failed(errors.New("cannot read tenant registry"))
		}
	}
	status, body, err := tenantRegistryResponse(rows, closed, assigned)
	if err == nil && s.CheckpointStatus != nil {
		body.(map[string]any)["recoveryCheckpoint"] = s.CheckpointStatus()
	}
	return status, body, err
}

func (s *Server) renameTenant(c *call) (int, any, error) {
	if !s.splitEdge() {
		return failed(store.ErrNotFound)
	}
	if c.token == "" || c.tenant.ActiveTenantID == "" || !c.tenant.PlatformAdmin {
		return failed(errForbidden)
	}
	var in struct {
		ID       string `json:"id"`
		Previous string `json:"previousName"`
		Name     string `json:"name"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if !tenantRegistryID.MatchString(in.ID) || !tenantDisplayName.MatchString(in.Previous) || !tenantDisplayName.MatchString(in.Name) || strings.TrimSpace(in.Name) != in.Name || in.Name == in.Previous {
		return failed(errBadRequest)
	}
	err := s.Auth.RenameTenant(c.r.Context(), c.token, c.tenant.ActiveTenantID, in.ID, in.Previous, in.Name)
	switch {
	case errors.Is(err, authn.ErrSession):
		return 401, map[string]string{"error": "sign in required"}, nil
	case errors.Is(err, store.ErrConflict):
		return 409, map[string]string{"error": "The registry changed or the name is in use. Reload the tenant list."}, nil
	case err != nil:
		return failed(err)
	}
	return ok(map[string]string{"id": in.ID, "name": in.Name})
}

func (s *Server) changeTenantRetention(c *call) (int, any, error) {
	if !s.splitEdge() {
		return failed(store.ErrNotFound)
	}
	if c.token == "" || c.tenant.ActiveTenantID == "" || !c.tenant.PlatformAdmin {
		return failed(errForbidden)
	}
	var in struct {
		ID       string `json:"id"`
		Previous *int   `json:"previousDays"`
		Days     *int   `json:"days"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if !tenantRegistryID.MatchString(in.ID) || in.Previous == nil || in.Days == nil || *in.Previous < 0 || *in.Days < 0 || *in.Previous == *in.Days {
		return failed(errBadRequest)
	}
	err := s.Auth.ChangeTenantRetention(c.r.Context(), c.token, c.tenant.ActiveTenantID, in.ID, *in.Previous, *in.Days)
	switch {
	case errors.Is(err, authn.ErrSession):
		return 401, map[string]string{"error": "sign in required"}, nil
	case errors.Is(err, store.ErrConflict):
		return 409, map[string]string{"error": "The registry changed. Reload the tenant list."}, nil
	case err != nil:
		return failed(err)
	}
	return ok(map[string]any{"id": in.ID, "backupRetentionDays": *in.Days})
}

func tenantRegistryResponse(rows []store.Tenant, closed map[string]string, assigned map[string]lifecycle.SavedTenantNetworks) (int, any, error) {
	out := make([]tenantView, 0, len(rows))
	for _, row := range rows {
		v := tenantView{ID: row.ID, State: row.State, BackupRetentionDays: row.BackupRetentionDays, IsDefault: row.Default}
		switch row.State {
		case "active", "suspended", "deleting":
			if !tenantDisplayName.MatchString(row.Name) {
				return failed(errors.New("invalid tenant display name"))
			}
			v.Name = row.Name
			v.ClosedReason = closed[row.ID]
			if a, ok := assigned[row.ID]; ok {
				view := networksView(a.TenantAssignment)
				v.tenantNetworks, v.AssignmentRevision = &view, a.Revision
				if a.Damaged {
					v.NetworksFault = damagedNetworks
				}
			}
		case "deleted": // Tombstones retain the ID, never the old name.
		default:
			return failed(errors.New("invalid tenant registry state"))
		}
		if !tenantRegistryID.MatchString(v.ID) {
			return failed(errors.New("invalid tenant registry ID"))
		}
		out = append(out, v)
	}
	return ok(map[string]any{"tenants": out})
}
