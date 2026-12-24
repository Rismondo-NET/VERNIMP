package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	serverSettingsPath = "/api/v1/server-settings"
	// changeServerSettings is the confirmed action. Its request is the whole
	// change, so a confirmation is good for exactly these values.
	changeServerSettings = approval.ServerSettingsChange
)

func (s *Server) serverSettingsRoutes() []route {
	return []route{
		{http.MethodGet, serverSettingsPath, false, "", s.getServerSettings, scopePlatform, viaNone},
		{http.MethodPut, serverSettingsPath, false, "", s.putServerSettings, scopePlatform, viaNone},
		{http.MethodPost, serverSettingsPath + "/review", false, "", s.reviewServerSettings, scopePlatform, viaNone},
		{http.MethodPost, serverSettingsPath + "/confirm", false, "", s.confirmServerSettings, scopePlatform, viaNone},
		{http.MethodPost, serverSettingsPath + "/revert", false, "", s.revertServerSettings, scopePlatform, viaNone},
	}
}

func serverSettingsRoute(rt route) bool {
	return rt.path == serverSettingsPath || len(rt.path) > len(serverSettingsPath) && rt.path[:len(serverSettingsPath)+1] == serverSettingsPath+"/"
}

// settingsAdmin admits the administrators of the server: with tenants the
// platform administrators, whatever their role in the open tenant is.
func (s *Server) settingsAdmin(c *call) error {
	if s.Settings == nil {
		return store.ErrNotFound
	}
	if c.token == "" || approval.IsMCP(c.r.Context()) {
		return errForbidden
	}
	if s.splitEdge() {
		if c.tenant.ActiveTenantID == "" || !c.tenant.PlatformAdmin {
			return errForbidden
		}
		return nil
	}
	if _, limited := authz.ReadableTeams(c.r.Context()); limited || !authz.Allow(authz.Role(c.user.Role), authz.Manage) {
		return errForbidden
	}
	return nil
}

func (s *Server) settingsChange(c *call) serversettings.Transaction {
	return func(ctx context.Context, change func(*sql.Tx, string) error) error {
		return sessionRefusal(s.Auth.InstallationChange(ctx, c.token, c.tenant.ActiveTenantID, c.user, change))
	}
}

// settingRefused names the field a refusal is about, so that the form can show
// it there.
func settingRefused(err error) (int, any, error) {
	var field *serversettings.FieldError
	if errors.As(err, &field) {
		return http.StatusBadRequest, map[string]string{"error": field.Message, "field": field.Key}, nil
	}
	return failed(err)
}

func (s *Server) getServerSettings(c *call) (int, any, error) {
	if err := s.settingsAdmin(c); err != nil {
		return failed(err)
	}
	view, err := s.Settings.View(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(view)
}

func (s *Server) reviewServerSettings(c *call) (int, any, error) {
	if err := s.settingsAdmin(c); err != nil {
		return failed(err)
	}
	var in serversettings.Change
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	review, err := s.Settings.Review(c.r.Context(), in)
	if err != nil {
		return settingRefused(err)
	}
	return ok(review)
}

func (s *Server) putServerSettings(c *call) (int, any, error) {
	if err := s.settingsAdmin(c); err != nil {
		return failed(err)
	}
	var in struct {
		confirmation
		serversettings.Change
	}
	defer in.OwnPassword.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	review, err := s.Settings.Review(c.r.Context(), in.Change)
	if err != nil {
		return settingRefused(err)
	}
	ctx := c.r.Context()
	if review.Confirm {
		request, _ := administration{Action: changeServerSettings, SettingsRevision: in.Revision, ServerSettings: in.Values}.canonical()
		if s.splitEdge() {
			ctx, err = s.confirmedInstallationChange(c, in.confirmation, review.Rule(), request)
		} else {
			ctx, err = s.personConfirmation(c, in.confirmation, review.Rule(), request)
		}
		if err != nil {
			return failed(err)
		}
	}
	if err := s.Settings.Save(ctx, in.Change, s.settingsChange(c)); err != nil {
		return settingRefused(err)
	}
	return s.getServerSettings(c)
}

// confirmedInstallationChange spends the confirmation of a platform
// administrator. The change is written on the platform, whose transaction
// checks the session and the platform grant again (InstallationChange). The
// role in the open tenant does not matter, so the tenant's check does not
// apply; a proof that is used again is still read again.
func (s *Server) confirmedInstallationChange(c *call, in confirmation, action string, request administration) (context.Context, error) {
	ctx := c.r.Context()
	cell := s.boundCell(c)
	if cell == nil {
		return ctx, errForbidden
	}
	c.edge = s
	again, err := cell.tenantConfirmAgain(ctx)
	if err != nil {
		return ctx, err
	}
	proof, err := cell.spendConfirmation(c, in.OwnPassword, in.ReauthID, authn.PurposeAdministration, action, request)
	if err != nil {
		return ctx, err
	}
	return approval.WithConfirmation(ctx, proof.Confirmation, func(ctx context.Context, q store.Querier) error {
		return proof.Stands(ctx, q, again)
	}), nil
}

// settingsTrial is the change of the console address the administrator saw when
// they answered.
func settingsTrial(c *call) (int64, error) {
	var in struct {
		Revision *int64 `json:"revision"`
	}
	if err := decode(c, &in); err != nil {
		return 0, err
	}
	if in.Revision == nil {
		return 0, fmt.Errorf("%w: name the revision of the change you answer", lifecycle.ErrInvalid)
	}
	return *in.Revision, nil
}

// confirmServerSettings keeps a changed console address. The request itself is
// the proof that the administrator reaches the server with it.
func (s *Server) confirmServerSettings(c *call) (int, any, error) {
	if err := s.settingsAdmin(c); err != nil {
		return failed(err)
	}
	trial, err := settingsTrial(c)
	if err != nil {
		return failed(err)
	}
	if err := s.Settings.Confirm(c.r.Context(), trial, c.r.Host, s.settingsChange(c)); err != nil {
		return failed(err)
	}
	return s.getServerSettings(c)
}

func (s *Server) revertServerSettings(c *call) (int, any, error) {
	if err := s.settingsAdmin(c); err != nil {
		return failed(err)
	}
	trial, err := settingsTrial(c)
	if err != nil {
		return failed(err)
	}
	if err := s.Settings.Undo(c.r.Context(), trial, s.settingsChange(c)); err != nil {
		return failed(err)
	}
	return s.getServerSettings(c)
}

// compactValues makes the confirmed request independent of the spacing in the
// JSON the browser sent.
func compactValues(values map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(values))
	for key, raw := range values {
		var v any
		if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
			out[key] = raw
			continue
		}
		out[key], _ = json.Marshal(v)
	}
	return out
}
