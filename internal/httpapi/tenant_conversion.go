package httpapi

import (
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const conversionPath = "/api/v1/tenant-conversion"

func (s *Server) convertTenant(c *call) (int, any, error) {
	ctx := c.r.Context()
	if s.splitEdge() || s.CellID != "" || c.tenant.ActiveTenantID != "" || c.token == "" || c.user.Role != string(authz.Admin) ||
		authn.UserSource(c.user) != authn.SourceLocal || approval.IsMCP(ctx) {
		return failed(errForbidden)
	}
	if _, limited := authz.ReadableTeams(ctx); limited {
		return failed(errForbidden)
	}
	var in struct {
		Name         string      `json:"name"`
		Password     secretField `json:"password"`
		Acknowledged bool        `json:"acknowledged"`
	}
	post := c.r.Method == "POST"
	if post {
		defer func() { in.Password.value.Zero() }()
		if c.r.TLS == nil || decode(c, &in) != nil || !in.Acknowledged || !tenantDisplayName.MatchString(in.Name) || strings.TrimSpace(in.Name) != in.Name ||
			in.Password.value.Len() == 0 || in.Password.value.Len() > 1024 {
			return failed(errBadRequest)
		}
		if s.TenantConversion != nil {
			if reason := s.TenantConversion(ctx, c.user, c.token, source(c.r), "", vault.Secret{}); reason != "ready" {
				return 409, map[string]string{"error": "Conversion unavailable.", "reason": reason}, nil
			}
			if err := s.reauthenticate(c, secretField{value: vault.NewSecret(in.Password.value.Reveal())}); err != nil {
				return failed(err)
			}
		}
	}
	reason := "managed_service_required"
	if s.TenantConversion != nil {
		reason = s.TenantConversion(ctx, c.user, c.token, source(c.r), in.Name, in.Password.value)
	}
	if !post {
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
