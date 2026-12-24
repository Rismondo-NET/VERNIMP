package httpapi

import (
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

func (s *Server) rootTrust(c *call) (int, any, error) {
	v, err := s.as(c).RootTrust(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(v)
}

func (s *Server) changeRootTrust(c *call) (int, any, error) {
	var in lifecycle.RootTrustInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	jobs, err := s.as(c).ChangeRootTrust(c.r.Context(), c.id(), in)
	if err != nil {
		return failed(err)
	}
	return http.StatusAccepted, map[string]any{"jobs": list(jobs)}, nil
}
