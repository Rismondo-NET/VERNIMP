package httpapi

import (
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

func (s *Server) createIssuingRoot(c *call) (int, any, error) {
	var in lifecycle.IssuingCAInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	id, err := s.as(c).CreateIssuingRoot(c.r.Context(), in)
	if err != nil {
		return failed(err)
	}
	return made(created{id})
}

func (s *Server) issuingCA(c *call) (int, any, error) {
	ca, err := s.as(c).GetIssuingCA(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(ca)
}

func (s *Server) activateIssuingRoot(c *call) (int, any, error) {
	var in struct {
		Fingerprint string `json:"fingerprint"`
	}
	if c.r.ContentLength != 0 {
		if err := decode(c, &in); err != nil {
			return failed(err)
		}
	}
	ca, err := s.as(c).ActivateIssuingRoot(c.r.Context(), c.id(), in.Fingerprint)
	if err != nil {
		return failed(err)
	}
	return ok(ca)
}

func (s *Server) prepareIssuingRootActivation(c *call) (int, any, error) {
	var in issuingca.Renewal
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	draft, err := s.as(c).PrepareIssuingRootActivation(c.r.Context(), c.id(), in)
	if err != nil {
		return failed(err)
	}
	return ok(draft)
}

func (s *Server) reviewIssuingDraft(c *call) (int, any, error) {
	found, err := s.as(c).ReviewIssuingCADraft(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(found)
}

func (s *Server) discardIssuingDraft(c *call) (int, any, error) {
	var in lifecycle.DiscardIssuingDraft
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).DiscardIssuingCADraft(c.r.Context(), c.id(), in); err != nil {
		return failed(err)
	}
	return nothing()
}
