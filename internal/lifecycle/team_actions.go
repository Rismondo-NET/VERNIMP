package lifecycle

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type teamAuthorizationKey struct{}

type teamAuthorization func(context.Context, store.Querier) (string, error)

func withTeamAuthorization(ctx context.Context, q store.Querier, authorize teamAuthorization) (context.Context, error) {
	team, err := authorize(ctx, q)
	if err != nil || team == "" {
		return ctx, err
	}
	recheck := func(ctx context.Context, q store.Querier) (string, error) {
		current, err := authorize(ctx, q)
		if err == nil && current != team {
			err = authz.ErrRole
		}
		return current, err
	}
	ctx = context.WithValue(ctx, teamAuthorizationKey{}, teamAuthorization(recheck))
	return audit.WithActingTeam(ctx, team), nil
}

// recheckTeamAuthorization verifies ownership and access in the same
// transaction that records the requested side effect.
func recheckTeamAuthorization(ctx context.Context, q store.Querier) error {
	if authorize, ok := ctx.Value(teamAuthorizationKey{}).(teamAuthorization); ok {
		_, err := authorize(ctx, q)
		return err
	}
	return nil
}

func owned(kind, id string) authz.OwnedResource {
	return authz.OwnedResource{Type: kind, ID: id}
}

func (a Acting) teamScope() authz.Scope {
	return authz.Scope{Global: a.who.Role, Teams: a.who.Teams}
}

func (a Acting) allowOwned(ctx context.Context, action authz.Action, objects ...authz.OwnedResource) (context.Context, error) {
	scope := a.teamScope()
	if authz.Allow(scope.Global, action) {
		return ctx, nil
	}
	if !scope.MayUseTeamAction(action) {
		return ctx, authz.ErrRole
	}
	tx, err := a.s.DB.SQL().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ctx, err
	}
	defer tx.Rollback()
	return withTeamAuthorization(ctx, tx, func(ctx context.Context, q store.Querier) (string, error) {
		return scope.AuthorizeResources(ctx, q, action, objects...)
	})
}

func (a Acting) allowCertificateOrder(ctx context.Context, action authz.Action, id string) (context.Context, error) {
	scope := a.teamScope()
	if authz.Allow(scope.Global, action) {
		return ctx, a.s.checkRestore(ctx)
	}
	if !scope.MayUseTeamAction(action) {
		return ctx, authz.ErrRole
	}
	ctx, err := withTeamAuthorization(ctx, a.s.DB.SQL(), func(ctx context.Context, q store.Querier) (string, error) {
		return scope.AuthorizeCertificateOrder(ctx, q, action, id)
	})
	if err != nil {
		return ctx, err
	}
	return ctx, a.s.checkRestore(ctx)
}

func pairingConflict(ctx context.Context, q store.Querier, binding store.Binding, overlap string) error {
	if authorize, ok := ctx.Value(teamAuthorizationKey{}).(teamAuthorization); ok {
		team, err := authorize(ctx, q)
		if err != nil {
			return err
		}
		owner := authz.Scope{Teams: []store.TeamGrant{{TeamID: team, Access: authz.TeamRead}}}
		if _, err := owner.AuthorizeResources(ctx, q, authz.Read, owned("binding", binding.ID)); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errPlaceUnavailable
			}
			return err
		}
	}
	if overlap != "" {
		return conflictf("%s is already paired on this host (binding %s)", overlap, binding.ID)
	}
	return conflictf("this place on the device is already paired with a certificate (binding %s of consumer %s)", binding.ID, binding.ConsumerID)
}

// errPlaceUnavailable is all a team hears of a pairing it may not see.
var errPlaceUnavailable = conflictf("this place on the device is unavailable")

func (a Acting) allowOwnedWork(ctx context.Context, action authz.Action, objects ...authz.OwnedResource) (context.Context, error) {
	ctx, err := a.allowOwned(ctx, action, objects...)
	if err != nil {
		return ctx, err
	}
	return ctx, a.s.checkRestore(ctx)
}

func (a Acting) allowVersion(ctx context.Context, action authz.Action, versionID, consumerID string) (context.Context, error) {
	scope := a.teamScope()
	if authz.Allow(scope.Global, action) {
		return ctx, nil
	}
	if !scope.MayUseTeamAction(action) {
		return ctx, authz.ErrRole
	}
	v, err := store.GetVersion(ctx, a.s.DB.SQL(), versionID)
	if err != nil {
		return ctx, err
	}
	return a.allowOwned(ctx, action, owned("certificate", v.CertificateID), owned("consumer", consumerID))
}

func (a Acting) allowVersionWork(ctx context.Context, action authz.Action, versionID, consumerID string) (context.Context, error) {
	ctx, err := a.allowVersion(ctx, action, versionID, consumerID)
	if err != nil {
		return ctx, err
	}
	return ctx, a.s.checkRestore(ctx)
}
