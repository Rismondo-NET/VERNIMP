package lifecycle

import (
	"context"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/rehearsal"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// MaintenanceStatus is advisory. These observations can overlap or change
// between reads. No hold is taken and no writer is fenced.
type MaintenanceStatus struct {
	CheckedAt     time.Time             `json:"checkedAt"`
	Queued        int                   `json:"queued"`
	Running       int                   `json:"running"`
	InProcess     int                   `json:"inProcess"`
	Quarantined   bool                  `json:"quarantined"`
	Blocker       *updates.InstallBlock `json:"blocker,omitempty"`
	RecoveryDrill rehearsal.Guide       `json:"recoveryDrill"`
}

// MaintenanceStatus uses the same durable work checks as a platform update,
// even without a prepared release. A failed check must never look idle.
func (a Acting) MaintenanceStatus(ctx context.Context) (*MaintenanceStatus, error) {
	if a.allow(authz.Manage) != nil || approval.IsMCP(ctx) {
		return nil, authz.ErrRole
	}
	s := a.s
	if s.Engine == nil || s.Clock == nil {
		return nil, errors.New("maintenance observations unavailable")
	}
	var v MaintenanceStatus
	q := s.DB.SQL()
	if err := q.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM jobs WHERE state='queued'),
		(SELECT count(*) FROM jobs WHERE state='running')`).Scan(&v.Queued, &v.Running); err != nil {
		return nil, err
	}
	var err error
	if v.Quarantined, err = backup.Quarantined(ctx, q); err != nil {
		return nil, err
	}
	if v.Blocker, err = s.installBlocker(ctx); err != nil {
		return nil, err
	}
	v.InProcess = s.Engine.Running()
	v.RecoveryDrill = rehearsal.Instructions()
	v.CheckedAt = s.Clock.Now().UTC()
	return &v, nil
}
