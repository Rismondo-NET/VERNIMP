package httpapi

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type adcsProfileView struct {
	store.ADCSProfile
	// HostID is the first agent, for clients that know only one.
	HostID string `json:"hostId"`
	// Agents say for each agent whether it can take a request now.
	Agents []adcsAgentView `json:"agents"`
}

type adcsAgentView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Cause is why the agent cannot take a request now. It is absent if it can.
	Cause string `json:"cause,omitempty"`
	Text  string `json:"text,omitempty"`
}

func (s *Server) viewADCSProfile(ctx context.Context, ca store.CAProfile, p store.ADCSProfile) (*adcsProfileView, error) {
	out := &adcsProfileView{ADCSProfile: p, HostID: p.HostIDs[0], Agents: []adcsAgentView{}}
	for _, id := range p.HostIDs {
		v, err := s.viewADCSAgent(ctx, id, ca.Environment)
		if err != nil {
			return nil, err
		}
		out.Agents = append(out.Agents, v)
	}
	return out, nil
}

func (s *Server) viewADCSAgent(ctx context.Context, id, environment string) (adcsAgentView, error) {
	h, err := workerchan.GetHost(ctx, s.db(), id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return adcsAgentView{}, err
	}
	v := adcsAgentView{ID: id, Name: h.Label()}
	if s.Service.Workers != nil {
		if v.Cause, err = s.Service.Workers.EnrollmentBlock(ctx, s.db(), id, environment); err != nil {
			return v, err
		}
	}
	if v.Cause != "" {
		v.Text = cause.Sentence(cause.Cause{Code: v.Cause}, false)
	}
	return v, nil
}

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

func (s *Server) readADCSDirectory(c *call) (int, any, error) {
	if c.r.ContentLength != 0 {
		if err := decode(c, &struct{}{}); err != nil {
			return failed(err)
		}
	}
	key, err := c.key()
	if err != nil {
		return failed(err)
	}
	j, created, err := s.as(c).ReadADCSDirectory(c.r.Context(), c.id(), key)
	if err != nil {
		return workerAdminStatus(err)
	}
	return accepted(j, "", created)
}

func (s *Server) adcsDirectory(c *call) (int, any, error) {
	view, err := s.as(c).ADCSDirectory(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(view)
}
