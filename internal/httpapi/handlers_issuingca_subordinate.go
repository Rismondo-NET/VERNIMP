package httpapi

import (
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

func (s *Server) createIssuingSubordinate(c *call) (int, any, error) {
	var in lifecycle.IssuingCAInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	id, err := s.as(c).CreateIssuingSubordinate(c.r.Context(), in)
	if err != nil {
		return failed(err)
	}
	return made(created{id})
}

func (s *Server) issuingCACSR(c *call) (int, any, error) {
	pem, err := s.as(c).IssuingCACSR(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	c.w.Header().Set("Content-Disposition", `attachment; filename="vernimp-ca.csr.pem"`)
	return http.StatusOK, rawBody{contentType: "application/x-pem-file", data: pem}, nil
}

func (s *Server) putIssuingCACertificate(c *call) (int, any, error) {
	var in issuingca.SignedCertificate
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	ca, err := s.as(c).PutIssuingCACertificate(c.r.Context(), c.id(), in)
	if err != nil {
		return failed(err)
	}
	return ok(ca)
}
