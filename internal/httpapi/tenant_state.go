package httpapi

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	stateTenantPath    = tenantsPath + "/state"
	deleteTenantPath   = tenantsPath + "/delete"
	contentsTenantPath = tenantsPath + "/{id}/contents"
	waitTenantPath     = tenantsPath + "/deletion-wait"

	// deleteTenantAction is what a directory user confirms at Microsoft.
	deleteTenantAction = "tenant.delete"
)

// TenantControl is what the split root does for the tenant registry.
type TenantControl struct {
	// Suspend and Resume close and open a tenant for new work.
	Suspend, Resume authn.TenantFence
	// Overview is what the list shows beside the registry, by tenant ID.
	Overview func(ctx context.Context) (map[string]TenantStatus, error)
	// Contents counts what one tenant holds.
	Contents func(ctx context.Context, id string) (TenantContents, error)
}

// TenantStatus has counts, sizes and times of one tenant.
type TenantStatus struct {
	Open         bool                      // it takes requests now
	Certificates *store.TenantCertificates // nil when its database cannot be read now
	Database     int64
	Archives     store.TenantArchive
	Change       store.TenantTransition // zero without one
	Requests     int                    // that it still answers while it is being suspended
	Jobs         int                    // that still run while it is being suspended
	WorkEnds     time.Time              // when running work is ended
}

// TenantContents is what a deletion takes away and a reactivation continues.
type TenantContents struct {
	Certificates store.TenantCertificates
	Work         store.TenantWork
	store.TenantObjects
}

func tenantControlRoute(rt route) bool {
	switch rt.method + " " + rt.path {
	case "POST " + deleteTenantPath, "GET " + contentsTenantPath, "POST " + waitTenantPath:
		return true
	}
	return false
}

func (s *Server) tenantControlRoutes() []route {
	return []route{
		{http.MethodPost, deleteTenantPath, false, "", s.deleteTenant, scopePlatform, viaNone},
		{http.MethodGet, contentsTenantPath, false, "", s.tenantContents, scopePlatform, viaNone},
		{http.MethodPost, waitTenantPath, false, "", s.setTenantDeletionWait, scopePlatform, viaNone},
	}
}

func (s *Server) tenantAdmin(c *call) error {
	if !s.splitEdge() || s.TenantControl == nil {
		return store.ErrNotFound
	}
	if c.token == "" || c.tenant.ActiveTenantID == "" || !c.tenant.PlatformAdmin {
		return errForbidden
	}
	return nil
}

// restoreReviewed refuses to change tenants while a restore of the installation
// waits for its review.
func (s *Server) restoreReviewed(c *call) error {
	held, err := backup.Quarantined(c.r.Context(), s.platformDB())
	if err == nil && held {
		return fmt.Errorf("%w: the installation was restored from a backup. Open Settings, Backup and release the installation first", lifecycle.ErrConflict)
	}
	return err
}

func tenantChangeFailed(err error, conflict string) (int, any, error) {
	switch {
	case errors.Is(err, authn.ErrSession):
		return 401, map[string]string{"error": "sign in required"}, nil
	case errors.Is(err, authn.ErrTenantBusy):
		return 409, map[string]string{"error": "This tenant is being changed. Try again in a moment."}, nil
	case errors.Is(err, store.ErrConflict):
		return 409, map[string]string{"error": conflict}, nil
	}
	return failed(err)
}

// changeTenantState suspends a tenant, takes that back, reactivates it or
// takes its deletion back. A suspension answers at once with "suspending"; the
// list shows how far it is.
func (s *Server) changeTenantState(c *call) (int, any, error) {
	if s.TenantTransition == nil {
		return failed(store.ErrNotFound)
	}
	if err := s.tenantAdmin(c); err != nil {
		return failed(err)
	}
	var in struct {
		ID       string `json:"id"`
		Previous string `json:"previousState"`
		State    string `json:"state"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if !tenantRegistryID.MatchString(in.ID) {
		return failed(errBadRequest)
	}
	ctx, active, state, restart := c.r.Context(), c.tenant.ActiveTenantID, in.State, false
	if in.ID == active {
		return 409, map[string]string{"error": "You are working in this tenant. Switch to another tenant first."}, nil
	}
	if err := s.restoreReviewed(c); err != nil {
		return failed(err)
	}
	var err error
	switch in.Previous + ">" + in.State {
	case "active>suspended":
		state = store.TenantSuspending
		err = s.Auth.BeginTenantSuspension(ctx, c.token, active, in.ID, s.TenantControl.Suspend)
	case "suspending>active":
		err = s.Auth.CancelTenantSuspension(ctx, c.token, active, in.ID, s.TenantControl.Resume)
	case "suspended>active":
		restart, err = s.Auth.ReactivateTenant(ctx, c.token, active, in.ID, s.TenantTransition)
	case "deleting>suspended":
		err = s.Auth.RestoreTenant(ctx, c.token, active, in.ID)
	default:
		return failed(errBadRequest)
	}
	if err != nil {
		return tenantChangeFailed(err, "The state of this tenant changed in the meantime. Look at the list again.")
	}
	return ok(map[string]any{"id": in.ID, "state": state, "restartRequired": restart})
}

// checkTenantDeletion says why a tenant cannot be deleted, before a person
// confirms it.
func (s *Server) checkTenantDeletion(c *call, change administration) error {
	if !c.tenant.PlatformAdmin || !tenantRegistryID.MatchString(change.TenantID) {
		return errForbidden
	}
	row, err := store.GetTenant(c.r.Context(), s.platformDB(), change.TenantID)
	if err != nil {
		return err
	}
	switch {
	case row.Default:
		return fmt.Errorf("%w: the first tenant cannot be deleted", lifecycle.ErrConflict)
	case row.State != "suspended":
		return fmt.Errorf("%w: suspend the tenant first", lifecycle.ErrConflict)
	case row.Name != change.Name:
		return fmt.Errorf("%w: the name does not match the name of the tenant", errBadRequest)
	}
	return nil
}

func (s *Server) deleteTenant(c *call) (int, any, error) {
	if err := s.tenantAdmin(c); err != nil {
		return failed(err)
	}
	var in struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		confirmation
	}
	defer in.OwnPassword.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	request, _ := administration{Action: deleteTenantAction, TenantID: in.ID, Name: in.Name}.canonical()
	cell := s.boundCell(c)
	if cell == nil {
		return failed(errForbidden)
	}
	c.edge = s
	if err := cmp.Or(s.restoreReviewed(c), s.checkTenantDeletion(c, request)); err != nil {
		return failed(err)
	}
	proof, err := cell.spendConfirmation(c, in.OwnPassword, in.ReauthID, authn.PurposeAdministration, request.Action, request)
	if err != nil {
		return failed(err)
	}
	due, err := s.Auth.DeleteTenant(c.r.Context(), c.token, c.tenant.ActiveTenantID, in.ID, in.Name, proof)
	if err != nil {
		return tenantChangeFailed(err, "The tenant changed in the meantime. Look at the list again.")
	}
	return ok(map[string]any{"id": in.ID, "state": "deleting", "dueAt": stamp(due)})
}

func (s *Server) tenantContents(c *call) (int, any, error) {
	if err := s.tenantAdmin(c); err != nil {
		return failed(err)
	}
	if !tenantRegistryID.MatchString(c.id()) {
		return failed(errBadRequest)
	}
	v, err := s.TenantControl.Contents(c.r.Context(), c.id())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return failed(err)
		}
		return 503, map[string]string{"error": "The database of this tenant cannot be read now, so its contents are not known."}, nil
	}
	return ok(map[string]any{"certificates": certificateCounts(v.Certificates), "work": map[string]int{"waitingJobs": v.Work.Waiting, "unconfirmedJobs": v.Work.Unconfirmed},
		"hosts": v.Hosts, "targets": v.Targets, "connections": v.Connections, "authorities": v.Authorities, "enrollmentProfiles": v.Enrollment})
}

func (s *Server) setTenantDeletionWait(c *call) (int, any, error) {
	if err := s.tenantAdmin(c); err != nil {
		return failed(err)
	}
	var in struct {
		Previous *int `json:"previousDays"`
		Days     *int `json:"days"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Previous == nil || in.Days == nil || *in.Days < 1 || *in.Days > 3650 || *in.Days == *in.Previous {
		return failed(errBadRequest)
	}
	if err := s.Auth.SetTenantDeletionDays(c.r.Context(), c.token, c.tenant.ActiveTenantID, *in.Previous, *in.Days); err != nil {
		return tenantChangeFailed(err, "The waiting time changed in the meantime. Look at the list again.")
	}
	return ok(map[string]any{"deletionWaitDays": *in.Days})
}

type tenantCertificateCounts struct {
	Count      int     `json:"count"`
	Expired    int     `json:"expired"`
	Due        int     `json:"due"`
	NextExpiry *string `json:"nextExpiryAt"`
}

func certificateCounts(v store.TenantCertificates) tenantCertificateCounts {
	return tenantCertificateCounts{v.Count, v.Expired, v.Due, stamp(v.NextExpiry)}
}

type tenantWorkView struct {
	Requests int `json:"requests"`
	Running  int `json:"runningJobs"`
}
