package httpapi

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The setting for how long a sign-in or a confirmation counts. With tenants the
// installation has one, and each tenant can only make it stricter for itself.
const (
	confirmAgainPath             = "/api/v1/settings/confirm-again"
	installationConfirmAgainPath = installationPath + "/confirm-again"
)

func (s *Server) confirmAgainRoutes() []route {
	return []route{
		{http.MethodGet, confirmAgainPath, false, authz.Manage, s.getConfirmAgain, scopeTenant, viaSession},
		{http.MethodPut, confirmAgainPath, false, authz.Manage, s.setConfirmAgain, scopeTenant, viaSession},
		{http.MethodGet, installationConfirmAgainPath, false, "", s.getConfirmAgain, scopePlatform, viaNone},
		{http.MethodPut, installationConfirmAgainPath, false, "", s.setConfirmAgain, scopePlatform, viaNone},
	}
}

// confirmAgainView: an empty value follows the installation, which only a
// tenant can do. Installation is what applies there, and the longest choice.
type confirmAgainView struct {
	Value        string `json:"value"`
	Installation string `json:"installation,omitempty"`
}

// readConfirmAgain reads the setting this server owns. q reads its database.
func (s *Server) readConfirmAgain(ctx context.Context, q store.Querier) (confirmAgainView, error) {
	own, err := store.ConfirmAgain(ctx, q)
	if err != nil || s.CellID == "" {
		return confirmAgainView{Value: authn.ConfirmAgain(own, "")}, err
	}
	installation, err := store.ConfirmAgain(ctx, s.platformDB())
	v := confirmAgainView{Value: own, Installation: authn.ConfirmAgain(installation, "")}
	if authn.ConfirmAgainRank(own) > authn.ConfirmAgainRank(v.Installation) {
		v.Value = ""
	}
	return v, err
}

// lasts orders what a value would mean here.
func (v confirmAgainView) lasts(value string) int {
	if v.Installation == "" {
		return authn.ConfirmAgainRank(value)
	}
	return authn.ConfirmAgainRank(authn.ConfirmAgain(v.Installation, value))
}

// rule: asking less often is the only change that somebody at a forgotten
// session would want, so it always asks.
func (v confirmAgainView) rule(value string) string {
	if v.lasts(value) > v.lasts(v.Value) {
		return approval.ConfirmAgainExtend
	}
	return approval.ConfirmAgainChange
}

func (v confirmAgainView) check(value string) error {
	rank := authn.ConfirmAgainRank(value)
	if rank < 0 && (value != "" || v.Installation == "") {
		return fmt.Errorf("%w: value must be always, 15m, 1h, 8h or session", errBadRequest)
	}
	if v.Installation != "" && rank > authn.ConfirmAgainRank(v.Installation) {
		return fmt.Errorf("%w: a tenant can ask more often than the installation, not less often", errBadRequest)
	}
	return nil
}

// ownsConfirmAgain is where this server keeps its setting. The installation's
// is for platform administrators only; elsewhere the route asks for the role.
func (s *Server) ownsConfirmAgain(c *call) (store.Querier, error) {
	if c.token == "" || approval.IsMCP(c.r.Context()) || s.splitEdge() && !c.tenant.PlatformAdmin {
		return nil, errForbidden
	}
	if s.CellID != "" {
		return s.db(), nil
	}
	return s.platformDB(), nil
}

func (s *Server) getConfirmAgain(c *call) (int, any, error) {
	own, err := s.ownsConfirmAgain(c)
	if err != nil {
		return failed(err)
	}
	v, err := s.readConfirmAgain(c.r.Context(), own)
	if err != nil {
		return failed(err)
	}
	return ok(v)
}

func (s *Server) setConfirmAgain(c *call) (int, any, error) {
	var in struct {
		confirmation
		Value string `json:"value"`
	}
	defer func() { in.OwnPassword.value.Zero() }()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	own, err := s.ownsConfirmAgain(c)
	if err != nil {
		return failed(err)
	}
	ctx := c.r.Context()
	have, err := s.readConfirmAgain(ctx, own)
	if err == nil {
		err = have.check(in.Value)
	}
	if err != nil {
		return failed(err)
	}
	if have.Value == in.Value {
		return ok(have)
	}
	request := administration{Action: approval.ConfirmAgainChange, ConfirmAgain: in.Value, Installation: s.splitEdge()}
	if s.splitEdge() {
		ctx, err = s.confirmedInstallationChange(c, in.confirmation, have.rule(in.Value), request)
	} else {
		ctx, err = s.personConfirmation(c, in.confirmation, have.rule(in.Value), request)
	}
	if err != nil {
		return failed(err)
	}
	write := func(tx *sql.Tx, actor string) error {
		now, err := s.readConfirmAgain(ctx, tx)
		if err != nil {
			return err
		}
		if err := now.check(in.Value); err != nil {
			return err
		}
		if err := approval.RequireConfirmation(ctx, tx, s.Auth.Clock.Now(), now.rule(in.Value)); err != nil {
			return err
		}
		detail := map[string]any{}
		approval.ConfirmationDetail(ctx, detail)
		return authn.SetConfirmAgain(ctx, tx, s.Audit, actor, now.Value, in.Value, detail)
	}
	if s.CellID != "" { // the proof checks the session and the role on the platform
		err = s.Service.DB.Tx(ctx, func(tx *sql.Tx) error { return write(tx, c.user.ID) })
	} else {
		err = s.Auth.InstallationChange(ctx, c.token, c.tenant.ActiveTenantID, c.user, write)
	}
	if err != nil {
		return failed(sessionRefusal(err))
	}
	return s.getConfirmAgain(c)
}
