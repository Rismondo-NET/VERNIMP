package httpapi

import "github.com/Rismondo-NET/VERNIMP/internal/lifecycle"

func (s *Server) createADCSProfile(c *call) (int, any, error) {
	var in lifecycle.ADCSProfileInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	id, err := s.as(c).SaveADCSProfile(c.r.Context(), "", in)
	if err != nil {
		return failed(err)
	}
	return made(created{id})
}

func (s *Server) updateADCSProfile(c *call) (int, any, error) {
	var in lifecycle.ADCSProfileInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if _, err := s.as(c).SaveADCSProfile(c.r.Context(), c.id(), in); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) recoverADCSRequest(c *call) (int, any, error) {
	var in lifecycle.ADCSRecoveryInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	j, err := s.as(c).RecoverADCSRequest(c.r.Context(), c.id(), in)
	if err != nil {
		return failed(err)
	}
	return accepted(j, "", false)
}
