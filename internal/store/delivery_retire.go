package store

import (
	"context"
	"database/sql"
	"slices"
	"strconv"
	"strings"
)

// DeliveryRetireFacts are what decides whether a stopped delivery can be
// retired: ended without being retried, because none of its places is paired
// any more and it never started to change anything.
type DeliveryRetireFacts struct {
	// Places are the places of the delivery's plan.
	Places int
	// PairedPlaces are places of the delivery's plan whose binding still
	// pairs the certificate with the consumer.
	PairedPlaces int
	// ChangedPlaces are places of the plan in any state but planned: the
	// delivery started to write them, wrote them, or restored them.
	ChangedPlaces int
	// Pairings are the bindings that pair the certificate with the consumer
	// now. Without a saved plan a retry would plan them, or only those of them
	// that the delivery was started for.
	Pairings int
	// WorkerOperations are the delivery's worker operations that hold it:
	// offered, leased, a write in any state, of unknown outcome after a lease,
	// of a kind that is not a read, or a read that is not one of the plan's.
	WorkerOperations int
	// InvalidatedReads are reads the plan offered that no agent ever leased
	// and that were invalidated when the job stopped (see
	// InvalidatedPlanRead). They read nothing and cannot run any more.
	InvalidatedReads int
	// ServiceApplies are entries of the service-apply journal of its job.
	ServiceApplies int
}

// RetireReads names what a delivery job may have left behind without changing
// the target: the worker operation kinds that only read the host, and the
// job's step that only reads it.
type RetireReads struct {
	Kinds    []string
	PlanStep string
	// Confirm, when set, also requires the read to belong to this plan.
	Confirm func(RetireOperation) bool
}

// RetireOperation is one worker operation of a delivery, as retirement sees
// it. Kind is empty when the operation text is not JSON or names no kind.
type RetireOperation struct {
	State, Lease, JobID, CallKey, Kind, DeliveryID string
	Expires                                        int64
	// Artifact and Password say whether the operation still refers to a
	// delivery artifact or an artifact password.
	Artifact, Password bool
}

// ReportedRead is a read the agent reported, with whatever result: it ended
// and changed nothing.
func (r RetireReads) ReportedRead(o RetireOperation) bool {
	return o.State == "reported" && slices.Contains(r.Kinds, o.Kind)
}

// InvalidatedPlanRead is an offer of a read by the plan step of job that was
// invalidated before any agent leased it: unknown outcome, no lease and no
// lease deadline ever recorded (a lease is never cleared once given), no
// artifact or password, and a call key of the plan step of this very job. Only
// such an operation is known never to have run. Anything else of unknown
// outcome, including a never-leased write, is not.
func (r RetireReads) InvalidatedPlanRead(o RetireOperation, jobID string) bool {
	if o.State != "unknown" || o.Lease != "" || o.Expires != 0 || o.Artifact || o.Password {
		return false
	}
	if jobID == "" || o.JobID != jobID || r.PlanStep == "" || !slices.Contains(r.Kinds, o.Kind) {
		return false
	}
	// The channel's call key: job/jobAttempt/step/stepAttempt/reconciling/index/hash.
	rest, ok := strings.CutPrefix(o.CallKey, jobID+"/")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 6 || parts[1] != r.PlanStep {
		return false
	}
	for _, n := range []string{parts[0], parts[2], parts[4]} {
		if _, err := strconv.ParseUint(n, 10, 32); err != nil {
			return false
		}
	}
	return parts[3] == "true" || parts[3] == "false"
}

// GetDeliveryRetireFacts reads the facts for delivery d.
func GetDeliveryRetireFacts(ctx context.Context, q Querier, d Deployment, reads RetireReads) (DeliveryRetireFacts, error) {
	var f DeliveryRetireFacts
	err := q.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM deployment_bindings WHERE deployment_id=?1),
		(SELECT count(*) FROM deployment_bindings p WHERE p.deployment_id=?1
			AND EXISTS (SELECT 1 FROM bindings b WHERE b.id=p.binding_id AND b.consumer_id=?2 AND b.certificate_id=?3)),
		(SELECT count(*) FROM deployment_bindings WHERE deployment_id=?1 AND state<>'planned'),
		(SELECT count(*) FROM bindings b WHERE b.consumer_id=?2 AND b.certificate_id=?3 AND NOT EXISTS (SELECT 1 FROM jobs j
			WHERE j.id=?4 AND json_extract(j.params,'$.delivery_targets')<>'' AND instr(','||json_extract(j.params,'$.delivery_targets')||',',','||b.id||',')=0)),
		(SELECT count(*) FROM service_apply_journal WHERE ?4<>'' AND job_id=?4)`, d.ID, d.ConsumerID, d.CertificateID, d.JobID).
		Scan(&f.Places, &f.PairedPlaces, &f.ChangedPlaces, &f.Pairings, &f.ServiceApplies)
	if err != nil {
		return f, err
	}
	ops, err := deliveryOperations(ctx, q, d)
	if err != nil {
		return f, err
	}
	for _, o := range ops {
		switch {
		case reads.Confirm != nil && !reads.Confirm(o):
			f.WorkerOperations++
		case reads.ReportedRead(o):
		case reads.InvalidatedPlanRead(o, d.JobID):
			f.InvalidatedReads++
		default:
			f.WorkerOperations++
		}
	}
	return f, nil
}

// deliveryOperations lists the worker operations of delivery d or of its job.
func deliveryOperations(ctx context.Context, q Querier, d Deployment) ([]RetireOperation, error) {
	// CASE keeps json_extract away from operations whose text is not JSON.
	rows, err := q.QueryContext(ctx, `SELECT state,lease,expires_ms,job_id,call_key,
			COALESCE(CASE WHEN json_valid(operation) THEN json_extract(operation,'$.kind') END,''),
			artifact_digest IS NOT NULL, password_secret_id IS NOT NULL, COALESCE(delivery_id,'')
		FROM worker_operations WHERE delivery_id=?1 OR (?2<>'' AND job_id=?2)`, d.ID, d.JobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RetireOperation
	for rows.Next() {
		var o RetireOperation
		var kind sql.NullString
		if err := rows.Scan(&o.State, &o.Lease, &o.Expires, &o.JobID, &o.CallKey, &kind, &o.Artifact, &o.Password, &o.DeliveryID); err != nil {
			return nil, err
		}
		o.Kind = kind.String
		out = append(out, o)
	}
	return out, rows.Err()
}

// RetirableDeliveries lists the stopped deliveries of a consumer and a
// certificate whose job can still be retried, newest first: the candidates
// for retirement once a place is removed. An empty certificateID lists
// candidates across the consumer for the removal check.
func RetirableDeliveries(ctx context.Context, q Querier, consumerID, certificateID string) ([]Deployment, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+readDepCols+` FROM deployments d
		WHERE d.consumer_id=?1 AND (?2='' OR d.certificate_id=?2) AND d.mode='deploy' AND d.state IN ('needs_attention','failed')
			AND EXISTS (SELECT 1 FROM jobs j WHERE j.id=d.job_id AND j.state IN ('needs_attention','failed'))
		ORDER BY d.created_ms DESC, d.rowid DESC`, consumerID, certificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Deployment
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeliveriesPlanning lists the deliveries whose plan holds the binding, and the
// separate ones that wait for it before they have a plan.
func DeliveriesPlanning(ctx context.Context, q Querier, bindingID string) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT deployment_id FROM deployment_bindings WHERE binding_id=?1
		UNION SELECT d.id FROM deployments d JOIN jobs j ON j.id=d.job_id
			WHERE d.separated_from<>'' AND json_extract(j.params,'$.delivery_targets')=?1`, bindingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
