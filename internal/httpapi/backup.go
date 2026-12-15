package httpapi

import (
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

var externalBackupHookAvailable = backup.ExternalHookAvailable

func (s *Server) backupStatus(c *call) (int, any, error) {
	clk := s.Clock
	if clk == nil {
		clk = clock.Real()
	}
	var manual *lifecycle.ConsoleBackupStatus
	if authz.Allow(authz.Role(c.user.Role), authz.Manage) {
		view, err := s.as(c).ConsoleBackupStatus(c.r.Context())
		if err != nil {
			return failed(err)
		}
		manual = &view
	}
	status, err := backup.ReadStatus(c.r.Context(), s.db(), clk)
	if err != nil {
		return failed(err)
	}
	status.HookAvailable = externalBackupHookAvailable()
	return ok(struct {
		backup.Status
		Manual *lifecycle.ConsoleBackupStatus `json:"manualBackup,omitempty"`
	}{status, manual})
}

func (s *Server) createBackup(c *call) (int, any, error) {
	var in struct {
		Revision string `json:"revision"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	record, err := s.as(c).CreateBackup(c.r.Context(), in.Revision)
	if err != nil {
		return failed(err)
	}
	return made(record)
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
