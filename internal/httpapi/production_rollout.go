package httpapi

import (
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func (s *Server) productionAgentUpdateSettings(c *call) (int, any, error) {
	settings, err := s.as(c).ProductionAgentUpdateSettings(c.r.Context())
	if err != nil {
		return workerAdminStatus(err)
	}
	return ok(settings)
}

func (s *Server) setProductionAgentUpdatePolicy(c *call) (int, any, error) {
	var policy workerchan.ProductionAgentUpdatePolicy
	if err := decode(c, &policy); err != nil {
		return failed(err)
	}
	if err := s.as(c).SetProductionAgentUpdatePolicy(c.r.Context(), policy); err != nil {
		return workerAdminStatus(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) clearProductionAgentReleaseHalt(c *call) (int, any, error) {
	var target workerchan.AgentUpdateTarget
	if err := decode(c, &target); err != nil {
		return failed(err)
	}
	if err := s.as(c).ClearProductionAgentReleaseHalt(c.r.Context(), target); err != nil {
		return workerAdminStatus(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) releaseProductionAgentSlot(c *call) (int, any, error) {
	var in struct {
		UpdateID string `json:"update_id"`
		Reason   string `json:"reason"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).ReleaseProductionAgentSlot(c.r.Context(), in.UpdateID, in.Reason); err != nil {
		return workerAdminStatus(err)
	}
	return http.StatusNoContent, nil, nil
}
