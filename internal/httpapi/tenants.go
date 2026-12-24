package httpapi

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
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
	FormerName          string `json:"formerName,omitempty"` // of a deleted tenant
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
	// Agents: how many use the tenant's own root. Absent while it is not open.
	Agents *workerchan.AgentRootCounts `json:"agents,omitempty"`
	*tenantOverview
}

// tenantOverview is what a provider compares its tenants by. It has counts,
// sizes and times, and the administrators the platform itself records.
type tenantOverview struct {
	CreatedAt  *string `json:"createdAt"`
	StateSince *string `json:"stateSince"`
	// Open: the tenant takes requests now.
	Open                bool     `json:"open"`
	Administrators      []string `json:"administrators"`
	AdministratorGroups []string `json:"administratorGroups"`
	// Certificates and OpenProblems are absent while nobody can read them.
	Certificates   *tenantCertificateCounts `json:"certificates,omitempty"`
	OpenProblems   *int                     `json:"openProblems,omitempty"`
	DatabaseBytes  int64                    `json:"databaseBytes"`
	BackupBytes    int64                    `json:"backupBytes"`
	BackupArchives int                      `json:"backupArchives"`
	LastBackupAt   *string                  `json:"lastBackupAt"`
	Change         *tenantChangeView        `json:"change,omitempty"`
}

// tenantChangeView is a suspension or deletion that is under way.
type tenantChangeView struct {
	Kind   string          `json:"kind"`
	EndsAt *string         `json:"endsAt"`
	Work   *tenantWorkView `json:"work,omitempty"`
}

// tenantOverviews completes the registry rows.
func (s *Server) tenantOverviews(ctx context.Context, rows []store.Tenant) (map[string]*tenantOverview, error) {
	if s.TenantControl == nil {
		return nil, nil
	}
	status, err := s.TenantControl.Overview(ctx)
	if err != nil {
		return nil, err
	}
	admins, err := store.ListTenantAdministrators(ctx, s.platformDB())
	if err != nil {
		return nil, err
	}
	installation, err := backup.ReadInstallation(ctx, s.platformDB())
	if err != nil {
		return nil, err
	}
	out := make(map[string]*tenantOverview, len(rows))
	for _, row := range rows {
		v, known := status[row.ID]
		if !known {
			continue
		}
		// A copy of the installation holds every tenant that existed then.
		last := v.Archives.Last
		if row.State != "deleted" && installation.LastCopy.After(last) && !installation.LastCopy.Before(row.Created) {
			last = installation.LastCopy
		}
		o := &tenantOverview{CreatedAt: stamp(row.Created), StateSince: stamp(row.StateSince), Open: v.Open,
			Administrators: list(admins[row.ID].Accounts), AdministratorGroups: list(admins[row.ID].Groups),
			DatabaseBytes: v.Database, BackupBytes: v.Archives.Bytes, BackupArchives: v.Archives.Count, LastBackupAt: stamp(last)}
		if v.Certificates != nil {
			counts := certificateCounts(*v.Certificates)
			o.Certificates, o.OpenProblems = &counts, &v.Certificates.OpenAlerts
		}
		if v.Change.Kind != "" {
			o.Change = &tenantChangeView{Kind: v.Change.Kind, EndsAt: stamp(v.Change.Due)}
			if v.Change.Kind == store.TenantSuspending {
				o.Change.EndsAt, o.Change.Work = stamp(v.WorkEnds), &tenantWorkView{v.Requests, v.Jobs}
			}
		}
		out[row.ID] = o
	}
	return out, nil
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
	if err != nil {
		return status, body, err
	}
	registry := body.(map[string]any)
	s.addAgentRoots(c, registry["tenants"].([]tenantView))
	registry["consoleOwnCA"] = s.consoleOwnCA(c, rows)
	if s.CheckpointStatus != nil {
		registry["recoveryCheckpoint"] = s.CheckpointStatus()
	}
	overviews, err := s.tenantOverviews(c.r.Context(), rows)
	if err != nil {
		return failed(errors.New("cannot read tenant registry"))
	}
	titles, err := store.TenantTitles(c.r.Context(), s.platformDB())
	if err != nil {
		return failed(errors.New("cannot read tenant registry"))
	}
	views := registry["tenants"].([]tenantView)
	for i := range views {
		views[i].tenantOverview = overviews[views[i].ID]
		if views[i].State == "deleted" {
			views[i].FormerName = strings.TrimSuffix(titles[views[i].ID], " (deleted)")
		}
	}
	days, err := store.TenantDeletionDays(c.r.Context(), s.platformDB())
	if err != nil {
		return failed(errors.New("cannot read tenant registry"))
	}
	registry["deletionWaitDays"] = days
	return status, body, nil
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
