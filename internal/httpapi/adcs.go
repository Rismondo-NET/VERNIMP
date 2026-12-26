package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adcs"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/windowscrl"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type adcsProfileView struct {
	store.ADCSProfile
	// HostID is the first agent, for clients that know only one.
	HostID string `json:"hostId"`
	// Agents say for each agent whether it can take a request now.
	Agents    []adcsAgentView `json:"agents"`
	RootCheck *adcs.RootCheck `json:"rootCheck,omitempty"`
	// RevocationList is for administrators, who can open the dialog behind it.
	RevocationList *windowscrl.Summary `json:"revocationList,omitempty"`
}

type adcsAgentView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Cause is why the agent cannot take a request now. It is absent if it can.
	Cause            string `json:"cause,omitempty"`
	Text             string `json:"text,omitempty"`
	canReadDirectory bool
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

// A warning needs recent, consistent evidence. Use the newest report of
// each eligible agent and identify the newest one in the warning. No
// directory read or comparison is part of saving, ordering or renewal.
func (s *Server) rootWarning(ctx context.Context, view *adcsProfileView, pem string) *adcs.RootCheck {
	now := s.Service.Clock.Now()
	var latest *adcs.RootCheck
	for _, agent := range view.Agents {
		if agent.Cause != "" || !agent.canReadDirectory {
			continue
		}
		_, at, raw, err := workerchan.Directory(ctx, s.db(), agent.ID)
		if err != nil || raw == nil || at.After(now) || now.Sub(at) > 24*time.Hour {
			return nil
		}
		check := adcs.RootMismatch(raw, view.CAConfig, pem, now)
		if check == nil || latest != nil && !slices.Equal(latest.Found, check.Found) {
			return nil
		}
		if latest == nil || at.After(latest.ReadAt) {
			check.Agent, check.ReadAt = agent.Name, at.UTC()
			latest = check
		}
	}
	return latest
}

func (s *Server) viewADCSAgent(ctx context.Context, id, environment string) (adcsAgentView, error) {
	h, err := workerchan.GetHost(ctx, s.db(), id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return adcsAgentView{}, err
	}
	v := adcsAgentView{ID: id, Name: h.Label(), canReadDirectory: h.ADCSPermission != ""}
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

func (s *Server) adcsRevocationList(c *call) (int, any, error) {
	var offset int
	if raw := c.r.URL.Query().Get("offset"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return failed(fmt.Errorf("%w: offset must be a nonnegative integer", errBadRequest))
		}
		offset = n
	}
	view, err := s.as(c).ADCSRevocationList(c.r.Context(), c.id(), offset)
	if err != nil {
		return failed(err)
	}
	return ok(view)
}

func (s *Server) setADCSRevocationList(c *call) (int, any, error) {
	var in struct {
		Enabled     *bool   `json:"enabled"`
		Key         string  `json:"key"`
		Address     *string `json:"address"`
		Review      string  `json:"review"`
		ReadNow     bool    `json:"readNow"`
		AcceptLower string  `json:"acceptLower"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).SetADCSRevocationList(c.r.Context(), c.id(), lifecycle.ADCSListChange{
		Enabled: in.Enabled, Key: in.Key, Address: in.Address, Review: in.Review, ReadNow: in.ReadNow, AcceptLower: in.AcceptLower,
	}); err != nil {
		return failed(err)
	}
	return nothing()
}

const uploadListRoute = http.MethodPost + " /api/v1/ca-profiles/{id}/adcs/revocation-list/file"

// uploadADCSRevocationList names the wrong file, so that the page can say it
// beside its field. No answer repeats anything from a file but its numbers.
func (s *Server) uploadADCSRevocationList(c *call) (int, any, error) {
	var in struct {
		Full        []byte `json:"full"`
		Delta       []byte `json:"delta"`
		AcceptLower string `json:"acceptLower"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	out, err := s.as(c).UploadADCSRevocationList(c.r.Context(), c.id(), lifecycle.ADCSListUpload{Full: in.Full, Delta: in.Delta, AcceptLower: in.AcceptLower})
	var file *windowscrl.FileError
	var lower *windowscrl.LowerUpload
	switch {
	case errors.As(err, &file):
		name := "full"
		if file.Delta {
			name = "delta"
		}
		return http.StatusBadRequest, map[string]string{"file": name, "error": file.Error()}, nil
	case errors.As(err, &lower):
		numbers := make([]map[string]string, 0, len(lower.Lower))
		for _, l := range lower.Lower {
			numbers = append(numbers, map[string]string{"kind": l.Kind, "number": l.Number, "digest": l.Digest})
		}
		return http.StatusConflict, map[string]any{"error": lower.Error(), "lower": numbers, "review": lower.Review}, nil
	case err != nil:
		return failed(err)
	}
	return ok(out)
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
