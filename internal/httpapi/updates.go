package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func (s *Server) updateStatus(c *call) (int, any, error) {
	v, err := s.Service.UpdateView(c.r.Context())
	if err != nil {
		return failed(err)
	}
	if c.user.Role != "admin" {
		// Private release descriptions can contain internal operational detail.
		v.ReleaseNotes = ""
	}
	if c.user.Role != "admin" || s.Service.CheckUpdateAllowed(c.r.Context()) != nil {
		v.Actions = []string{}
		v.InstallBlocked = nil
	}
	return ok(v)
}

// heldExpiryWarnings lists the stored expiry warnings while an update hold
// closes Alerts. A failed read is an error, never an empty list.
func (s *Server) heldExpiryWarnings(c *call) (int, any, error) {
	v, err := s.Service.HeldExpiryWarnings(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(v)
}

func (s *Server) updateCheck(c *call) (int, any, error) {
	if err := s.as(c).CheckUpdate(c.r.Context()); err != nil {
		return failed(err)
	}
	return s.updateStatus(c)
}

func (s *Server) updatePolicy(c *call) (int, any, error) {
	var in struct {
		Daily          *bool           `json:"daily"`
		Token          *secretField    `json:"token"`
		PolicyRevision json.RawMessage `json:"policyRevision"`
	}
	err := decode(c, &in)
	if in.Token != nil {
		defer in.Token.value.Zero()
	}
	if err != nil {
		return failed(err)
	}
	if in.Daily == nil {
		return failed(fmt.Errorf("%w: daily must be true or false", errBadRequest))
	}
	// Only omission opts a legacy client out of the comparison. An explicit
	// null must not silently turn a conditional edit into an unconditional one.
	var expected *string
	if in.PolicyRevision != nil && (json.Unmarshal(in.PolicyRevision, &expected) != nil || expected == nil || *expected == "") {
		return failed(fmt.Errorf("%w: policyRevision must be a non-empty string", errBadRequest))
	}
	var token *vault.Secret
	if in.Token != nil {
		token = &in.Token.value
		if !updates.ValidToken(*token) {
			return failed(fmt.Errorf("%w: invalid release read token format", errBadRequest))
		}
	}
	if err := s.as(c).UpdatePolicy(c.r.Context(), *in.Daily, token, expected); err != nil {
		return failed(err)
	}
	return s.updateStatus(c)
}

func (s *Server) updateRequest(action string) func(*call) (int, any, error) {
	return func(c *call) (int, any, error) {
		var in struct {
			ConfirmWithSession bool        `json:"confirmWithSession"`
			RequestID          *string     `json:"requestId"`
			Version            string      `json:"version"`
			ReleaseID          int64       `json:"releaseId"`
			Password           secretField `json:"password"`
			ReauthID           string      `json:"reauthId"`
		}
		defer in.Password.value.Zero()
		if err := decode(c, &in); err != nil {
			return failed(err)
		}
		if in.ConfirmWithSession && action != "install" {
			return failed(fmt.Errorf("%w: only installations require confirmation", errBadRequest))
		}
		if in.RequestID != nil {
			if action != "cancel" || *in.RequestID == "" || in.Version != "" || in.ReleaseID != 0 || !in.Password.value.IsZero() || in.ReauthID != "" {
				return failed(fmt.Errorf("%w: select an unconfirmed request", errBadRequest))
			}
			if err := s.as(c).DismissUpdate(c.r.Context(), *in.RequestID); err != nil {
				return failed(err)
			}
			return s.updateStatus(c)
		}
		if !updates.ValidVersion(in.Version) || in.ReleaseID <= 0 || action != "install" && (!in.Password.value.IsZero() || in.ReauthID != "") {
			return failed(fmt.Errorf("%w: select a valid release", errBadRequest))
		}
		ctx := c.r.Context()
		if in.ConfirmWithSession {
			var err error
			ctx, err = s.orderInstallContext(c, in.Password, in.ReauthID)
			if err != nil {
				return failed(err)
			}
		}
		if err := s.as(c).RequestUpdate(ctx, action, in.Version, in.ReleaseID, func() error {
			if in.ConfirmWithSession {
				return approval.CheckConfirmation(ctx, s.platformDB())
			}
			return s.confirmPerson(c, in.Password, in.ReauthID, authn.PurposeUpdateInstall, installRequest{in.Version, in.ReleaseID})
		}); err != nil {
			return failed(err)
		}
		return http.StatusAccepted, nil, nil
	}
}
