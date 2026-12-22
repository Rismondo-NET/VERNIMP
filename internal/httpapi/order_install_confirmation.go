package httpapi

import (
	"context"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (s *Server) orderInstallContext(c *call, password secretField, reauthID string) (context.Context, error) {
	return s.loginConfirmationContext(c, password, reauthID, s.Auth.OrderInstallConfirmation)
}

// Only the explicitly scoped handlers choose a proof. Neither sign-in choice
// opens the general recent confirmation window.
func (s *Server) loginConfirmationContext(c *call, password secretField, reauthID string,
	check func(context.Context, store.Querier, string, store.User) (authn.Confirmation, error)) (context.Context, error) {
	ctx := c.r.Context()
	if !password.value.IsZero() || reauthID != "" {
		return ctx, fmt.Errorf("%w: choose one way to confirm", errBadRequest)
	}
	if c.token == "" || approval.IsMCP(ctx) {
		return ctx, errForbidden
	}
	if s.CellID != "" {
		return ctx, fmt.Errorf("%w: confirm this action with your password or with Microsoft; a tenant does not accept the sign-in as a confirmation", errBadRequest)
	}
	current, err := check(ctx, s.platformDB(), c.token, c.user)
	if err != nil {
		return ctx, err
	}
	if current.At.IsZero() {
		return ctx, errForbidden
	}
	// A logout or role change between preview and commit cancels the write.
	return approval.WithConfirmation(ctx, current, func(ctx context.Context, q store.Querier) error {
		verified, err := check(ctx, q, c.token, c.user)
		if err == nil && !verified.At.Equal(current.At) {
			return errForbidden
		}
		return err
	}), nil
}

func orderAction(action string) bool {
	switch action {
	case approval.ActionIssue, approval.ActionRenew, approval.ActionForceRenew, approval.ActionReissueDeliver:
		return true
	}
	return false
}
