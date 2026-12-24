package adcs

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// Managed says what is known about the request of a managed certificate whose
// job stopped. Only the agent can ask the CA, and it does so when the job is
// retried, so an answer that waits to be read is not an outcome yet.
type Managed struct {
	Open     bool // the CA may hold the request, or have issued for it
	Answered bool // the agent has an answer that a retry reads
	Request  int32
}

// ManagedRequest reads what is known about the job's request.
func ManagedRequest(ctx context.Context, q store.Querier, job engine.Job) (Managed, error) {
	r, err := requestOf(ctx, q, job.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return Managed{}, nil
	}
	if err != nil {
		return Managed{}, err
	}
	out := Managed{Request: r.id}
	switch r.state {
	case "submitting":
		if out.Open, err = approval.DeviceRequestSent(ctx, q, job.ID); err != nil {
			return out, err
		}
	case "unknown", "pending", "parked":
		out.Open = true
	default:
		return out, nil
	}
	out.Answered, err = workerchan.EnrollmentAnswered(ctx, q, job.ID, r.poll)
	return out, err
}

// ErrRequestMoved refuses to close a request that an agent took or answered
// since it was reviewed.
var ErrRequestMoved = errors.New("the Windows agent took or answered the request in the meantime")

// CloseManaged ends the request of a managed certificate. Nothing is sent. open
// is what the review said about the request. An agent gets work without the
// engine, so only this transaction can say whether that is still true. No agent
// can take the request after the job has ended in the same transaction.
func (s *Issuer) CloseManaged(ctx context.Context, tx *sql.Tx, job engine.Job, actor, outcome string, open bool) error {
	if now, err := ManagedRequest(ctx, tx, job); err != nil {
		return err
	} else if now.Answered || now.Open != open {
		return ErrRequestMoved
	}
	res, err := tx.ExecContext(ctx, `UPDATE adcs_requests SET state='failed',disposition=?,checked_ms=? WHERE job_id=? AND state IN ('submitting','unknown','pending','parked')`,
		cause.ADCSDeviceClosed, store.Ms(s.Clock.Now()), job.ID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return err
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "adcs.request_recovery", ObjectType: "job", ObjectID: job.ID,
		Detail: map[string]any{"decision": "close", "case": outcome, "certificate": job.SubjectID}})
}
