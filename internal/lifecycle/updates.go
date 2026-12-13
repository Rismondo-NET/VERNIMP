package lifecycle

import (
	"context"
	"errors"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func (s *Service) UpdateView(ctx context.Context) (updates.View, error) { return s.Updates.View(ctx) }

func (a Acting) CheckUpdate(ctx context.Context) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return updateError(a.s.Updates.Check(ctx, a.who.ID, false))
}

func (a Acting) DismissUpdate(ctx context.Context, id string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return updateError(a.s.Updates.Dismiss(ctx, a.who.ID, id))
}

func (a Acting) UpdatePolicy(ctx context.Context, daily bool, token *vault.Secret, expected *string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return updateError(a.s.Updates.Policy(ctx, a.who.ID, daily, token, expected))
}

func (a Acting) RequestUpdate(ctx context.Context, action, version string, releaseID int64, reauth func() error) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if action == "install" {
		if reauth == nil {
			return authz.ErrRole
		}
		// A request that would be refused does not cost the confirmation.
		if err := a.s.CheckUpdateRequest(ctx, action, version, releaseID); err != nil {
			return err
		}
		if err := reauth(); err != nil {
			return err
		}
	}
	return updateError(a.s.Updates.Request(ctx, a.who.ID, action, version, releaseID))
}

// CheckUpdateRequest says why RequestUpdate would refuse, so that it is said
// before anybody confirms an installation.
func (s *Service) CheckUpdateRequest(ctx context.Context, action, version string, releaseID int64) error {
	return updateError(s.Updates.CheckRequest(ctx, action, version, releaseID))
}

func updateError(err error) error {
	switch {
	case errors.Is(err, updates.ErrPublicToken):
		return invalid("the public release source does not accept a token")
	case errors.Is(err, updates.ErrUnavailable), errors.Is(err, updates.ErrBusy), errors.Is(err, updates.ErrStale),
		errors.Is(err, updates.ErrPolicyChanged), errors.Is(err, updates.ErrDelivery), errors.Is(err, updates.ErrWait):
		return fmt.Errorf("%w: %w", ErrConflict, err)
	default:
		return err
	}
}

func (s *Service) CheckUpdateAllowed(ctx context.Context) error { return s.checkRestore(ctx) }

func (s *Service) UpdatePending() (bool, error) {
	if s.UpdateHold == nil {
		return false, nil
	}
	return s.UpdateHold()
}

// UpdateDrained requires no in-process pass or outstanding lease. Lease state
// is durable; an unreported expiry is not treated as a safe step boundary.
func (s *Service) UpdateDrained(ctx context.Context) (bool, error) {
	pending, err := s.UpdatePending()
	if err != nil || !pending || s.Engine.Running() != 0 {
		return false, err
	}
	if quarantined, err := backup.Quarantined(ctx, s.DB.SQL()); err != nil || quarantined {
		return false, err
	}
	return s.noExternalStep(ctx)
}

func (s *Service) noExternalStep(ctx context.Context) (bool, error) {
	var busy bool
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM worker_operations WHERE state IN ('leased','unknown'))
		OR EXISTS(SELECT 1 FROM worker_agent_updates WHERE state IN ('leased','downloaded'))
		OR EXISTS(SELECT 1 FROM notification_outbox WHERE state='sending')`).Scan(&busy)
	return !busy, err
}

func (s *Service) CanInstallUpdate(ctx context.Context) error {
	paused, err := backup.Quarantined(ctx, s.DB.SQL())
	if err != nil {
		return err
	}
	if paused {
		return backup.QuarantineError()
	}
	ok, err := s.noExternalStep(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return updates.ErrDelivery
	}
	return nil
}
