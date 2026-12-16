package lifecycle

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// RollbackReview narrows an exact rollback to the delivery and services seen
// in the version checklist. It grants no permission or approval.
type RollbackReview struct {
	JobID           string    `json:"jobId"`
	VersionID       string    `json:"versionId"`
	UpdatedAt       time.Time `json:"updatedAt"`
	Bindings        []string  `json:"bindings"`
	RestoreBindings []string  `json:"restoreBindings"`
}

// Check inside admission, before consuming an approval. A later no-op or
// import also invalidates a checklist, even if an ordinary rollback is safe.
func (r RollbackReview) check(ctx context.Context, tx *sql.Tx, d store.Deployment, planned, changed []store.DeploymentBinding) error {
	stale := conflictf("the delivery or its services changed. Review the certificate and jobs before rolling back")
	if d.Retired || d.SupersededBy != "" || d.RollbackJobID != "" || d.JobID != r.JobID || d.VersionID != r.VersionID ||
		r.UpdatedAt.IsZero() || !d.Updated.Equal(r.UpdatedAt) || len(changed) == 0 ||
		(d.State != deploy.StateSucceeded && d.State != deploy.StateFailed && d.State != deploy.StateNeedsAttention) {
		return stale
	}
	history, err := store.ListDeployments(ctx, tx, d.ConsumerID)
	if err != nil {
		return err
	}
	latest := slices.IndexFunc(history, func(candidate store.Deployment) bool {
		return candidate.CertificateID == d.CertificateID && !candidate.Retired
	})
	if latest < 0 || history[latest].ID != d.ID {
		return stale
	}
	bindings, err := store.ListBindings(ctx, tx, d.ConsumerID, d.CertificateID)
	if err != nil {
		return err
	}
	if len(bindings) != len(planned) {
		return stale
	}
	tokens := make([]string, len(bindings))
	paired := make(map[string]bool, len(bindings))
	for i, b := range bindings {
		tokens[i] = deploy.BindingReview(b)
		paired[b.ID] = true
	}
	for _, p := range planned {
		if !paired[p.BindingID] || p.SupersededBy != "" {
			return stale
		}
		delete(paired, p.BindingID)
	}
	ids := make([]string, len(changed))
	for i, p := range changed {
		// A write intent alone is insufficient for the guided path.
		if p.State != store.BindBound && p.State != store.BindVerified {
			return stale
		}
		ids[i] = p.BindingID
	}
	slices.Sort(tokens)
	slices.Sort(ids)
	if !slices.Equal(tokens, slices.Sorted(slices.Values(r.Bindings))) || !slices.Equal(ids, slices.Sorted(slices.Values(r.RestoreBindings))) {
		return stale
	}
	return nil
}
