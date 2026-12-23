package httpapi

import (
	"encoding/hex"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const conversionPath = "/api/v1/tenant-conversion"

// Answers of the conversion check that are not the code of a blocker.
const (
	ConversionReady    = "ready"
	ConversionAccepted = "accepted"
	ConversionUnknown  = "unknown"

	ConversionOtherSessions = "other_sessions"
)

// ConversionObject is one record or place that a blocker is about.
type ConversionObject struct {
	Label string `json:"label"`
	Link  string `json:"link,omitempty"`
	// Hint says what to choose on that page when the entry itself does not.
	Hint string `json:"hint,omitempty"`
	// JobKind is the kind of a job that is in the way, and NextAttempt when it
	// tries again by itself.
	JobKind     string     `json:"jobKind,omitempty"`
	NextAttempt *time.Time `json:"nextAttempt,omitempty"`
}

// ConversionBlocker is one thing in the way of a conversion, in words an
// administrator can act on. Link leads to the page that clears it.
type ConversionBlocker struct {
	Code    string             `json:"code"`
	Title   string             `json:"title"`
	Action  string             `json:"action"`
	Link    string             `json:"link,omitempty"`
	Objects []ConversionObject `json:"objects,omitempty"`
	More    bool               `json:"more,omitempty"`
}

// ConversionCheck is the outcome of a check or an order. Reason repeats the
// first blocker. Other sessions come last, so they are the reason only when
// nothing else has to be done first.
type ConversionCheck struct {
	Reason   string
	Blockers []ConversionBlocker
}

// Done derives the reason from the collected blockers.
func (c ConversionCheck) Done() ConversionCheck {
	c.Reason = ConversionReady
	if len(c.Blockers) != 0 {
		c.Reason = c.Blockers[0].Code
	}
	return c
}

func conversionRefused(check ConversionCheck) (int, any, error) {
	return 409, map[string]any{"error": "Conversion unavailable.", "reason": check.Reason, "blockers": check.list()}, nil
}

func (c ConversionCheck) list() []ConversionBlocker {
	if c.Blockers == nil {
		return []ConversionBlocker{}
	}
	return c.Blockers
}

func (s *Server) canConvertTenant(c *call) bool {
	ctx := c.r.Context()
	if s.splitEdge() || s.CellID != "" || c.tenant.ActiveTenantID != "" || c.token == "" || c.user.Role != string(authz.Admin) ||
		(authn.UserSource(c.user) != authn.SourceLocal && authn.UserSource(c.user) != authn.SourceDirectory) || approval.IsMCP(ctx) {
		return false
	}
	_, limited := authz.ReadableTeams(ctx)
	return !limited
}

func (s *Server) convertTenant(c *call) (int, any, error) {
	ctx := c.r.Context()
	if !s.canConvertTenant(c) {
		return failed(errForbidden)
	}
	var in struct {
		Name         string      `json:"name"`
		ReauthID     string      `json:"reauthId"`
		Password     secretField `json:"password"`
		Acknowledged bool        `json:"acknowledged"`
	}
	post := c.r.Method == "POST"
	if post {
		directory := authn.UserSource(c.user) == authn.SourceDirectory
		defer func() { in.Password.value.Zero() }()
		if c.r.TLS == nil || decode(c, &in) != nil || !in.Acknowledged || !tenantDisplayName.MatchString(in.Name) || strings.TrimSpace(in.Name) != in.Name ||
			directory != (in.ReauthID != "") || directory == (in.Password.value.Len() > 0) || len(in.ReauthID) > 1024 || in.Password.value.Len() > 1024 {
			return failed(errBadRequest)
		}
		if s.TenantConversion != nil {
			if directory {
				if s.atRegisteredAddress(c) != nil || s.Auth.SpendTenantConversion(ctx, c.user, c.token, in.Name, in.ReauthID) != nil {
					return failed(errForbidden)
				}
				in.Password.value = vault.SecretString(in.ReauthID)
			}
			if check := s.TenantConversion(ctx, c.user, c.token, source(c.r), "", vault.Secret{}); check.Reason != ConversionReady {
				return conversionRefused(check)
			}
			if !directory {
				if err := s.reauthenticate(c, secretField{value: vault.NewSecret(in.Password.value.Reveal())}); err != nil {
					return failed(err)
				}
			}
		}
	}
	check := ConversionCheck{Blockers: []ConversionBlocker{{Code: "managed_service_required", Title: "This server is not a standard managed installation.",
		Action: "Conversion needs the packaged Linux service with its update service. Install that package on a server, restore a backup of this installation there and convert that one."}}}.Done()
	if s.TenantConversion != nil {
		check = s.TenantConversion(ctx, c.user, c.token, source(c.r), in.Name, in.Password.value)
	}
	if !post {
		if check.Reason == ConversionOtherSessions {
			list, revision, err := s.Auth.OtherConversionSessions(ctx, c.user, c.token)
			if err != nil {
				return failed(err)
			}
			if len(list) == 0 {
				return failed(store.ErrConflict)
			}
			return 200, map[string]any{"ready": false, "reason": check.Reason, "blockers": check.list(), "otherSessions": list, "revision": revision}, nil
		}
		return 200, map[string]any{"ready": check.Reason == ConversionReady, "reason": check.Reason, "blockers": check.list()}, nil
	}
	if check.Reason == ConversionAccepted {
		return 202, map[string]string{"state": "accepted"}, nil
	}
	if check.Reason == ConversionUnknown {
		return 503, map[string]string{"error": "Check service status before retrying."}, nil
	}
	return conversionRefused(check)
}

func (s *Server) signOutOthers(c *call) (int, any, error) {
	if !s.canConvertTenant(c) || c.r.TLS == nil || s.TenantConversion == nil {
		return failed(errForbidden)
	}
	var in struct {
		confirmation
		Revision string `json:"revision"`
	}
	defer func() { in.OwnPassword.value.Zero() }()
	if decode(c, &in) != nil || len(in.Revision) != 64 || len(in.ReauthID) > 1024 || in.OwnPassword.value.Len() > 1024 {
		return failed(errBadRequest)
	}
	if _, err := hex.DecodeString(in.Revision); err != nil || strings.ToLower(in.Revision) != in.Revision {
		return failed(errBadRequest)
	}
	ctx := c.r.Context()
	stillBlocked := s.TenantConversion(ctx, c.user, c.token, source(c.r), "", vault.Secret{}).Reason == ConversionOtherSessions
	if !stillBlocked && !c.user.External() {
		return failed(store.ErrConflict)
	}
	if c.user.External() {
		if in.ReauthID == "" || !in.OwnPassword.value.IsZero() {
			return failed(errBadRequest)
		}
		if s.atRegisteredAddress(c) != nil {
			return failed(errForbidden)
		}
	} else if err := s.verifyConfirmation(c, in.OwnPassword, in.ReauthID, authn.PurposeAdministration, authn.SignOutOthersRequest(in.Revision)); err != nil {
		return failed(err)
	}
	if err := s.Auth.SignOutOthers(ctx, c.user, c.token, in.Revision, in.ReauthID, stillBlocked); err != nil {
		return failed(err)
	}
	return 204, nil, nil
}
