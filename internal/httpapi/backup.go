package httpapi

import (
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

var externalBackupHookAvailable = backup.ExternalHookAvailable

func (s *Server) backupStatus(c *call) (int, any, error) {
	clk := s.Clock
	if clk == nil {
		clk = clock.Real()
	}
	status, err := backup.ReadStatus(c.r.Context(), s.db(), clk)
	if err != nil {
		return failed(err)
	}
	status.HookAvailable = externalBackupHookAvailable()
	return ok(status)
}

func (s *Server) acknowledgeRestore(c *call) (int, any, error) {
	var in struct {
		InventoryReviewed     bool `json:"inventoryReviewed"`
		RevocationsReconciled bool `json:"revocationsReconciled"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).AcknowledgeRestore(c.r.Context(), in.InventoryReviewed, in.RevocationsReconciled); err != nil {
		return failed(err)
	}
	return nothing()
}
