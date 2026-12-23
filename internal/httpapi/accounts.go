package httpapi

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The route selects the action. The self-service route never accepts a user ID.
// A password never becomes part of a directory request or an audit detail.
func (s *Server) localChange(action string) func(*call) (int, any, error) {
	return func(c *call) (int, any, error) {
		var in struct {
			confirmation
			Password secretField `json:"password"`
			Role     string      `json:"role"`
		}
		defer func() { in.Password.value.Zero(); in.OwnPassword.value.Zero() }()
		if err := decode(c, &in); err != nil {
			return failed(err)
		}
		id := c.id()
		ctx := c.r.Context()
		if c.token == "" {
			return failed(authz.ErrRole)
		}
		if action == authn.ChangePassword {
			if c.user.External() {
				return failed(authz.ErrRole)
			}
			id = c.user.ID
		}
		if action == authn.ResetPassword || action == authn.ChangePassword {
			if err := authn.CheckPassword(in.Password.value); err != nil {
				return failed(err)
			}
		} else if !in.Password.value.IsZero() {
			return failed(errBadRequest)
		}
		if action != authn.ChangeRole && in.Role != "" {
			return failed(errBadRequest)
		}
		if s.splitEdge() && action != authn.ChangePassword {
			return s.changeTenantUser(c, in.confirmation, administration{Action: action, UserID: id, Role: in.Role}, in.Password.value)
		}
		if s.splitEdge() {
			if err := s.verifyConfirmation(c, in.OwnPassword, in.ReauthID, authn.PurposeAdministration, nil); err != nil {
				return failed(err)
			}
			return s.changeTenantPassword(c, in.Password.value)
		}
		var by context.Context
		var err error
		if action == authn.ChangePassword {
			by, err = s.personConfirmation(c, in.confirmation, action, nil)
		} else {
			by, err = s.changeConfirmation(c, in.confirmation, administration{Action: action, UserID: id, Role: in.Role})
		}
		if err != nil {
			return failed(err)
		}
		u, err := s.Auth.ChangeLocal(ctx, c.user, c.token, action, id, in.Role, in.Password.value, func(tx *sql.Tx, lost bool) error {
			_, err := s.as(c).ApproverChanged(ctx, tx, id, lost)
			return err
		}, s.confirmedChange(by, action))
		if err != nil {
			return failed(err)
		}
		if action == authn.ChangePassword {
			dropSessionCookie(c)
		}
		if action == authn.DeleteAccount {
			return nothing()
		}
		return ok(viewUser(u))
	}
}

func dropSessionCookie(c *call) {
	http.SetCookie(c.w, &http.Cookie{Name: CookieName, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func (s *Server) getAccessPolicy(c *call) (int, any, error) {
	policy, err := s.as(c).AccessPolicy(c.r.Context(), nil)
	if err != nil {
		return failed(err)
	}
	return ok(policy)
}

func (s *Server) setAccessPolicy(c *call) (int, any, error) {
	var in struct {
		confirmation
		lifecycle.AccessChange
	}
	defer func() { in.OwnPassword.value.Zero() }()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if c.token == "" {
		return failed(authz.ErrRole)
	}
	ctx, err := s.changeConfirmation(c, in.confirmation, administration{Action: changeAccess, Policy: &in.AccessChange})
	if err != nil {
		return failed(err)
	}
	policy, err := s.as(c).ChangeAccessPolicy(ctx, in.AccessChange, func(q store.Querier) error {
		if err := approval.RequireConfirmation(ctx, q, s.Clock.Now(), changeAccess); err != nil || s.CellID != "" {
			return err // in a tenant the session is on the platform: the proof reread it
		}
		return s.Auth.CheckAccountSession(ctx, q, c.user, c.token)
	})
	if err != nil {
		return failed(err)
	}
	return ok(policy)
}
