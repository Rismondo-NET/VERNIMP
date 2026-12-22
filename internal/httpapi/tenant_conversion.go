package httpapi

import (
	"encoding/hex"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const conversionPath = "/api/v1/tenant-conversion"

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
			if reason := s.TenantConversion(ctx, c.user, c.token, source(c.r), "", vault.Secret{}); reason != "ready" {
				return 409, map[string]string{"error": "Conversion unavailable.", "reason": reason}, nil
			}
			if !directory {
				if err := s.reauthenticate(c, secretField{value: vault.NewSecret(in.Password.value.Reveal())}); err != nil {
					return failed(err)
				}
			}
		}
	}
	reason := "managed_service_required"
	if s.TenantConversion != nil {
		reason = s.TenantConversion(ctx, c.user, c.token, source(c.r), in.Name, in.Password.value)
	}
	if !post {
		if reason == "other_sessions" {
			list, revision, err := s.Auth.OtherConversionSessions(ctx, c.user, c.token)
			if err != nil {
				return failed(err)
			}
			if len(list) == 0 {
				return 200, map[string]any{"ready": false, "reason": "busy"}, nil
			}
			return 200, map[string]any{"ready": false, "reason": reason, "otherSessions": list, "revision": revision}, nil
		}
		return 200, map[string]any{"ready": reason == "ready", "reason": reason}, nil
	}
	if reason == "accepted" {
		return 202, map[string]string{"state": "accepted"}, nil
	}
	if reason == "unknown" {
		return 503, map[string]string{"error": "Check service status before retrying."}, nil
	}
	return 409, map[string]string{"error": "Conversion unavailable.", "reason": reason}, nil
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
	stillBlocked := s.TenantConversion(ctx, c.user, c.token, source(c.r), "", vault.Secret{}) == "other_sessions"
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
