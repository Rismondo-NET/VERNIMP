package lifecycle

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
)

type UploadResolutionInput struct {
	BindingID string `json:"bindingId"`
	Confirm   bool   `json:"confirm,omitempty"`
	Attempt   *int   `json:"attempt,omitempty"`
}

func uploadResolutionConflict(err error) error {
	if errors.Is(err, deploy.ErrUploadResolutionUnavailable) || errors.Is(err, deploy.ErrUploadSelectionChanged) ||
		errors.Is(err, deploy.ErrUploadPropagationPending) {
		return conflictf("%s", err)
	}
	return err
}

// CheckUploadAvailable reports whether the delivery can offer a local action
// to check the upload. Opening the delivery never contacts the target.
func (a Acting) CheckUploadAvailable(ctx context.Context, depID string) (bool, error) {
	if err := a.allow(authz.Manage); err != nil {
		return false, err
	}
	_, _, err := a.s.Deployer.UploadResolutionScope(ctx, a.s.DB.SQL(), depID, "")
	if errors.Is(err, deploy.ErrUploadResolutionUnavailable) {
		return false, nil
	}
	return err == nil, err
}

func (a Acting) ResolveUpload(ctx context.Context, depID string, in UploadResolutionInput) (deploy.UploadSelection, error) {
	var out deploy.UploadSelection
	if err := a.allow(authz.Manage); err != nil || approval.IsMCP(ctx) {
		return out, authz.ErrRole
	}
	if in.BindingID == "" {
		return out, invalid("name the binding to check")
	}
	if err := a.s.checkRestore(ctx); err != nil {
		return out, err
	}
	job, _, err := a.s.Deployer.UploadResolutionScope(ctx, a.s.DB.SQL(), depID, in.BindingID)
	if err != nil {
		return out, uploadResolutionConflict(err)
	}
	if in.Confirm {
		if in.Attempt == nil {
			return out, invalid("check the upload before confirming this attempt")
		}
		if *in.Attempt != job.Attempt {
			return out, conflictf("the delivery was retried. Check the upload again")
		}
	}
	release, ok := a.s.Engine.TryReadLock(job.LockKey)
	if !ok {
		return out, conflictf("another job is using this connection. Try the check again when it finishes")
	}
	defer release()
	if current, _, err := a.s.Deployer.UploadResolutionScope(ctx, a.s.DB.SQL(), depID, in.BindingID); err != nil || current.ID != job.ID || current.Attempt != job.Attempt {
		if err == nil {
			err = deploy.ErrUploadResolutionUnavailable
		}
		return out, uploadResolutionConflict(err)
	}
	out, err = a.s.Deployer.ResolveUpload(ctx, a.s.Engine, job, in.BindingID, a.who.ID, in.Confirm)
	return out, uploadResolutionConflict(err)
}
