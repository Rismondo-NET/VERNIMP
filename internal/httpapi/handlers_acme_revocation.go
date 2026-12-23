package httpapi

import (
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (s *Server) revokeACMEVersion(c *call) (int, any, error) {
	var in struct {
		CAProfileID string `json:"caProfileId"`
		Fingerprint string `json:"fingerprint"`
		Reason      *int   `json:"reasonCode"`
		typedConfirmation
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Reason == nil || in.CAProfileID == "" || in.Fingerprint == "" {
		return failed(errBadRequest)
	}
	cert, err := store.GetCertificate(c.r.Context(), s.db(), c.id())
	if err != nil {
		return failed(err)
	}
	if err := requireTypedName(approval.ActionACMERevoke, in.TypedName, cert.Name); err != nil {
		return failed(err)
	}
	r, err := s.as(c).RevokeACMEVersion(c.r.Context(), cert.ID, c.r.PathValue("versionId"), in.CAProfileID, in.Fingerprint, *in.Reason)
	if err != nil {
		return failed(err)
	}
	return ok(r)
}

func (s *Server) reportLeakedKey(c *call) (int, any, error) {
	if err := s.as(c).ReportLeakedKey(c.r.Context(), c.id(), c.r.PathValue("versionId")); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) withdrawLeakedKey(c *call) (int, any, error) {
	if err := s.as(c).WithdrawLeakedKey(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return nothing()
}
