package httpapi

import (
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (s *Server) revokeIssuingVersion(c *call) (int, any, error) {
	var in struct {
		VersionID         string `json:"versionId"`
		ReasonCode        *int   `json:"reasonCode"`
		RestoreRevocation bool   `json:"restoreRevocation"`
		typedConfirmation
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.ReasonCode == nil {
		return failed(errBadRequest)
	}
	version, err := store.GetVersion(c.r.Context(), s.db(), in.VersionID)
	if err != nil {
		return failed(err)
	}
	cert, err := store.GetCertificate(c.r.Context(), s.db(), version.CertificateID)
	if err != nil {
		return failed(err)
	}
	if err := requireTypedName(approval.ActionCARevoke, in.TypedName, cert.Name); err != nil {
		return failed(err)
	}
	v, err := s.as(c).RevokeIssuingVersion(c.r.Context(), c.id(), in.VersionID, *in.ReasonCode, in.RestoreRevocation)
	if err != nil {
		return failed(err)
	}
	if v.CRLStatus == "pending" {
		return http.StatusAccepted, v, nil
	}
	return ok(v)
}

func (s *Server) listIssuingRevocations(c *call) (int, any, error) {
	revs, err := s.as(c).ListIssuingRevocations(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"revocations": revs})
}
