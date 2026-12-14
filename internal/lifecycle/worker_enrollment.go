package lifecycle

import (
	"context"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type WorkerBulkCodeInput struct {
	Name        string     `json:"name"`
	Environment string     `json:"environment"`
	Expires     *time.Time `json:"expiresAt,omitempty"`
}

// WorkerBulkCodes lists bulk enrollment codes. Deleted codes are included only
// when includeDeleted is set.
func (a Acting) WorkerBulkCodes(ctx context.Context, includeDeleted bool) ([]workerchan.BulkCode, error) {
	if err := a.allow(authz.Manage); err != nil {
		return nil, err
	}
	if a.s.Workers == nil {
		return []workerchan.BulkCode{}, nil
	}
	return a.s.Workers.BulkCodes(ctx, includeDeleted)
}

func (a Acting) CreateWorkerBulkCode(ctx context.Context, in WorkerBulkCodeInput) (workerchan.BulkCode, vault.Secret, error) {
	var empty workerchan.BulkCode
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return empty, vault.Secret{}, err
	}
	if a.s.Workers == nil {
		return empty, vault.Secret{}, conflictf("enable the worker HTTPS listener first")
	}
	if err := checkName(in.Name); err != nil {
		return empty, vault.Secret{}, err
	}
	if err := checkEnvironment(in.Environment); err != nil {
		return empty, vault.Secret{}, err
	}
	b, code, err := a.s.Workers.CreateBulkCode(ctx, a.who.ID, in.Name, in.Environment, in.Expires)
	if errors.Is(err, workerchan.ErrInvalid) {
		return empty, vault.Secret{}, invalid("choose an expiry in the future or omit the expiry date")
	}
	return b, code, err
}

func (a Acting) RevokeWorkerBulkCode(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	if a.s.Workers == nil {
		return conflictf("enable the worker HTTPS listener first")
	}
	return a.s.Workers.RevokeBulkCode(ctx, a.who.ID, id)
}

// DeleteWorkerBulkCode revokes the code if it is active, rejects requests still
// pending with it and removes it from the list. Hosts enrolled with it keep
// their reference.
func (a Acting) DeleteWorkerBulkCode(ctx context.Context, id string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	if a.s.Workers == nil {
		return conflictf("enable the worker HTTPS listener first")
	}
	return a.s.Workers.DeleteBulkCode(ctx, a.who.ID, id)
}
