package httpapi

import "github.com/Rismondo-NET/VERNIMP/internal/acmeserver"

func (s *Server) previewCertManager(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in acmeserver.CertManagerInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	preview, err := s.as(c).PreviewCertManager(c.r.Context(), c.id(), in)
	if err != nil {
		return failed(err)
	}
	return ok(preview)
}
