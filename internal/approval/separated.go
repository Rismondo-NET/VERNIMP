package approval

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// separatedRoot is the delivery job that this delivery was a part of until the
// host held one of its places. Admission covered that place in the root job, so
// the separate delivery runs under the same approval. Only the records of the
// two deliveries say so, never a parameter of the job: the same version, the
// same consumer and the same certificate, and one place less in the root.
func separatedRoot(ctx context.Context, q store.Querier, job engine.Job) (root engine.Job, err error) {
	if job.SubjectType != "deployment" || job.Params["action"] != ActionDeliver {
		return root, nil
	}
	var id string
	err = q.QueryRowContext(ctx, `SELECT o.job_id FROM deployments d JOIN deployments o ON o.id=d.separated_from
		AND o.version_id=d.version_id AND o.consumer_id=d.consumer_id AND o.certificate_id=d.certificate_id AND o.mode=d.mode
		WHERE d.id=? AND d.job_id=? AND d.separated_from<>'' AND o.separated_from=''`, job.SubjectID, job.ID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return root, nil
	}
	if err != nil {
		return root, err
	}
	root, err = engine.JobIn(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) {
		return engine.Job{}, nil
	}
	if err == nil && (root.Kind != job.Kind || root.Params["action"] != ActionDeliver) {
		return engine.Job{}, nil
	}
	return root, err
}
