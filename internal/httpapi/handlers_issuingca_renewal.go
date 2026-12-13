package httpapi

import "github.com/Rismondo-NET/VERNIMP/internal/issuingca"

func (s *Server) renewIssuingCA(c *call) (int, any, error) {
	var in issuingca.Renewal
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	ca, err := s.as(c).RenewIssuingCA(c.r.Context(), c.id(), in)
	if err != nil {
		return failed(err)
	}
	return ok(ca)
}
