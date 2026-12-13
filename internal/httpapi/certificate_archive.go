package httpapi

import "fmt"

func (s *Server) archiveCertificate(c *call) (int, any, error) {
	var in struct {
		Archived    *bool  `json:"archived"`
		ConfirmName string `json:"confirmName"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Archived == nil {
		return failed(fmt.Errorf("%w: archived is required", errBadRequest))
	}
	if err := s.as(c).SetCertificateArchived(c.r.Context(), c.id(), in.ConfirmName, *in.Archived); err != nil {
		return failed(err)
	}
	return nothing()
}
