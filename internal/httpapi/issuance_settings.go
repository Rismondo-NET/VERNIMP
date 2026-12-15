package httpapi

import "github.com/Rismondo-NET/VERNIMP/internal/lifecycle"

func (s *Server) setDNSZones(c *call) (int, any, error) {
	var in struct {
		Expected []string `json:"expectedZones"`
		Zones    []string `json:"zones"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Expected == nil {
		return failed(errBadRequest)
	}
	if err := s.as(c).SetDNSZones(c.r.Context(), c.id(), in.Expected, in.Zones); err != nil {
		return failed(err)
	}
	return nothing()
}

type profileConfirmation struct {
	ConfirmName string `json:"confirmName"`
}

func (s *Server) deleteDNSProfile(c *call) (int, any, error) {
	var in profileConfirmation
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).DeleteDNSProfile(c.r.Context(), c.id(), in.ConfirmName); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) deleteCAProfile(c *call) (int, any, error) {
	var in profileConfirmation
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).DeleteCAProfile(c.r.Context(), c.id(), in.ConfirmName); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) issuanceSettings(c *call) (int, any, error) {
	settings, err := s.as(c).IssuanceSettings(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(settings)
}

func (s *Server) saveIssuanceSettings(c *call) (int, any, error) {
	var in struct {
		Revision string `json:"revision"`
		lifecycle.IssuanceSelection
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).SaveIssuanceSettings(c.r.Context(), in.Revision, in.IssuanceSelection); err != nil {
		return failed(err)
	}
	return nothing()
}
