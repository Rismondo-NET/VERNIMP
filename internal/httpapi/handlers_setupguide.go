package httpapi

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/setupguide"
)

func (s *Server) setupGuide() setupguide.Progress {
	return setupguide.Progress{DB: s.Service.DB, Audit: s.Audit, Clock: s.Service.Clock}
}

func (s *Server) readSetupGuide(c *call) (int, any, error) {
	state, err := s.setupGuide().Read(c.r.Context(), c.user.ID)
	if err != nil {
		return failed(err)
	}
	return ok(state)
}

func (s *Server) saveSetupGuide(c *call) (int, any, error) {
	var in struct {
		Version *int64 `json:"version"`
		Action  string `json:"action"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	switch in.Action {
	case "show", "save", "continue", "back", "defer", "pause":
		return s.changeSetupGuide(c, in.Version, in.Action)
	default:
		return failed(fmt.Errorf("%w: choose a setup progress action", errBadRequest))
	}
}

func (s *Server) finishSetupGuide(c *call) (int, any, error) {
	var in struct {
		Version *int64 `json:"version"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	return s.changeSetupGuide(c, in.Version, "finish")
}

func (s *Server) changeSetupGuide(c *call, version *int64, action string) (int, any, error) {
	if version == nil || *version < 0 {
		return failed(fmt.Errorf("%w: a non-negative version is required", errBadRequest))
	}
	state, err := s.setupGuide().Change(c.r.Context(), c.user.ID, *version, action)
	switch {
	case errors.Is(err, setupguide.ErrConflict):
		return http.StatusConflict, struct {
			Error   string           `json:"error"`
			Current setupguide.State `json:"current"`
		}{err.Error(), state}, nil
	case errors.Is(err, setupguide.ErrInvalid):
		return failed(fmt.Errorf("%w: %s", errBadRequest, err))
	case err != nil:
		return failed(err)
	default:
		return ok(state)
	}
}
