package lifecycle

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func (a Acting) ProductionAgentUpdateSettings(ctx context.Context) (workerchan.ProductionAgentUpdateSettings, error) {
	if err := a.allow(authz.Read); err != nil {
		return workerchan.ProductionAgentUpdateSettings{}, err
	}
	c := a.s.Workers
	if c == nil {
		c = &workerchan.Channel{DB: a.s.DB}
	}
	return c.ProductionAgentUpdateSettings(ctx)
}

func (a Acting) SetProductionAgentUpdatePolicy(ctx context.Context, policy workerchan.ProductionAgentUpdatePolicy) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if a.s.Workers == nil {
		return workerchan.ErrUnavailable
	}
	err := a.s.Workers.SetProductionAgentUpdatePolicy(ctx, a.who.ID, policy)
	switch {
	case errors.Is(err, workerchan.ErrInvalid):
		return invalid("the production default must be automatic, manual or off, and the parallel limit must be at least one")
	default:
		return err
	}
}

func (a Acting) ClearProductionAgentReleaseHalt(ctx context.Context, target workerchan.AgentUpdateTarget) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if a.s.Workers == nil {
		return workerchan.ErrUnavailable
	}
	err := a.s.Workers.ClearProductionAgentReleaseHalt(ctx, a.who.ID, target)
	if errors.Is(err, workerchan.ErrInvalid) {
		return invalid("invalid agent version or SHA-256")
	}
	return err
}

func (a Acting) ReleaseProductionAgentSlot(ctx context.Context, update, reason string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if a.s.Workers == nil {
		return workerchan.ErrUnavailable
	}
	err := a.s.Workers.ReleaseProductionAgentSlot(ctx, a.who.ID, update, reason)
	if errors.Is(err, workerchan.ErrInvalid) {
		return invalid("provide an update ID and a reason of 1–512 bytes")
	}
	return err
}
