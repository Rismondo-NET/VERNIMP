package store

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
)

// ConsumerUse counts what still depends on a consumer. A consumer may only be
// deleted when every count is zero: nothing is removed along with it.
type ConsumerUse struct {
	// Bindings are the pairings of certificates with places on the consumer.
	Bindings int
	// Deliveries counts all imports and deliveries except attempts retired
	// before any change. Failed or cancelled alone is not enough.
	Deliveries int
	// OpenJobs are queued, running or parked jobs that name the consumer.
	OpenJobs int
	// OpenRequests are certificate requests, not yet finished, that ask for
	// delivery to the consumer.
	OpenRequests int
	// LiveApprovals are active approvals, live and not superseded, that name
	// the consumer or one of its bindings, plus every UnreadableApprovals: an
	// approval this server cannot read might name it.
	LiveApprovals int
	// UnreadableApprovals are those of LiveApprovals whose stored objects or
	// bindings are in no form this server writes. They hold every consumer
	// until they are revoked or expire.
	UnreadableApprovals int
	// DiscoveryDrafts are discovery claims that propose a pairing on the
	// consumer.
	DiscoveryDrafts int
}

// InUse says whether anything still depends on the consumer.
func (u ConsumerUse) InUse() bool { return u != ConsumerUse{} }

// ConsumerDraft is a claimed certificate whose draft plans a delivery here.
type ConsumerDraft struct {
	SightingID      string `json:"sightingId"`
	CertificateName string `json:"certificateName"`
}

// ConsumerDrafts lists what ConsumerUse counts as DiscoveryDrafts.
func ConsumerDrafts(ctx context.Context, q Querier, id string) ([]ConsumerDraft, error) {
	rows, err := q.QueryContext(ctx, `SELECT d.sighting_id,c.name FROM discovery_claims d JOIN certificates c ON c.id=d.certificate_id
		WHERE CASE WHEN json_valid(d.draft) THEN json_extract(d.draft, '$.consumerId') END = ? ORDER BY c.name,d.sighting_id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConsumerDraft
	for rows.Next() {
		var d ConsumerDraft
		if err := rows.Scan(&d.SightingID, &d.CertificateName); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetConsumerUse counts what depends on the consumer at now. now decides which
// approvals have expired.
func GetConsumerUse(ctx context.Context, q Querier, id string, now time.Time) (ConsumerUse, error) {
	var u ConsumerUse
	// CASE keeps json_extract away from rows whose text is not JSON: the order
	// of the terms of an AND is not guaranteed.
	err := q.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM bindings WHERE consumer_id=?1),
		(SELECT count(*) FROM deployments d WHERE d.consumer_id=?1
			AND NOT EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=d.id)),
		(SELECT count(*) FROM jobs WHERE state IN ('queued','running','needs_attention')
			AND (subject_id=?1 OR instr(params, ?1) > 0)),
		(SELECT count(*) FROM certificate_requests WHERE state IN (?2,?3,?4)
			AND CASE WHEN json_valid(input) THEN json_extract(input, '$.consumerId') END = ?1),
		(SELECT count(*) FROM discovery_claims
			WHERE CASE WHEN json_valid(draft) THEN json_extract(draft, '$.consumerId') END = ?1)`,
		id, RequestSubmitted, RequestApproved, RequestRunning).
		Scan(&u.Bindings, &u.Deliveries, &u.OpenJobs, &u.OpenRequests, &u.DiscoveryDrafts)
	if err != nil {
		return u, err
	}
	u.LiveApprovals, u.UnreadableApprovals, err = consumerApprovals(ctx, q, id, now)
	return u, err
}

// consumerApprovals counts the live approvals that hold the consumer. The
// approvals table keeps its objects in two forms, so they are read here
// rather than with SQL's JSON functions, which fail on the second: a list of
// {type, id} references, and for a standing renewal approval (kind standing,
// no action) the record {scope, confirmedBy, pairingCheck} that binds it to a
// digest of the pairings and names no object. A standing approval names its
// bindings in binding_ids. An approval holds the consumer if it names it or
// one of its bindings; one whose objects or bindings are in neither form may
// name anything, so it holds every consumer.
func consumerApprovals(ctx context.Context, q Querier, id string, now time.Time) (named, unreadable int, err error) {
	bindings := map[string]bool{}
	rows, err := q.QueryContext(ctx, `SELECT id FROM bindings WHERE consumer_id=?`, id)
	if err != nil {
		return 0, 0, err
	}
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			rows.Close()
			return 0, 0, err
		}
		bindings[b] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, 0, err
	}
	// Live as the approval service reads it: active, not superseded, not expired.
	rows, err = q.QueryContext(ctx, `SELECT kind,action,objects,binding_ids FROM approvals
		WHERE state='active' AND superseded_by='' AND `+LiveApprovalExpiry, Ms(now))
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, action, objects, bound string
		if err := rows.Scan(&kind, &action, &objects, &bound); err != nil {
			return 0, 0, err
		}
		refs, ok := approvalRefs(kind, action, objects)
		var ids []string
		if ok {
			ok = strictJSON(bound, &ids)
		}
		if !ok {
			named++
			unreadable++
			continue
		}
		holds := false
		for _, r := range refs {
			holds = holds || (r.Type == "consumer" && r.ID == id) || (r.Type == "binding" && bindings[r.ID])
		}
		for _, b := range ids {
			holds = holds || bindings[b]
		}
		if holds {
			named++
		}
	}
	return named, unreadable, rows.Err()
}

// approvalRef is one object an approval names.
type approvalRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// approvalRefs reads the objects column of an approval. ok is false for text
// in neither form the approval service writes.
func approvalRefs(kind, action, objects string) ([]approvalRef, bool) {
	text := strings.TrimSpace(objects)
	if kind == "standing" && action == "" && strings.HasPrefix(text, "{") {
		var record struct {
			Scope        string `json:"scope"`
			ConfirmedBy  string `json:"confirmedBy"`
			PairingCheck string `json:"pairingCheck"`
		}
		return nil, strictJSON(text, &record)
	}
	var refs []approvalRef
	if !strictJSON(text, &refs) {
		return nil, false
	}
	for _, r := range refs {
		if r.Type == "" {
			return nil, false
		}
	}
	return refs, true
}

// LiveApprovalExpiry is the condition for an approval that has not expired, with
// the time now as its argument. Zero means no end date for these kinds only.
const LiveApprovalExpiry = `(expires_ms>? OR (expires_ms=0 AND (kind='standing' AND action IN ('','expired_retention') OR action IN ('first_delivery','reissue_deliver'))))`

// strictJSON decodes exactly one JSON value into v, refusing unknown fields
// and trailing text.
func strictJSON(text string, v any) bool {
	d := json.NewDecoder(strings.NewReader(text))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(new(json.RawMessage)) == io.EOF
}

// OpenObjectAlerts lists the conditions of an object's open alerts.
func OpenObjectAlerts(ctx context.Context, q Querier, objectType, id string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT condition FROM alerts
		WHERE object_type=? AND object_id=? AND state='open' ORDER BY condition`, objectType, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var condition string
		if err := rows.Scan(&condition); err != nil {
			return nil, err
		}
		out = append(out, condition)
	}
	return out, rows.Err()
}

// OpenAlertMessages are the messages of the open alerts of one condition, by object.
func OpenAlertMessages(ctx context.Context, q Querier, objectType, condition string) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT object_id,message FROM alerts WHERE object_type=? AND condition=? AND state='open'`, objectType, condition)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, message string
		if err := rows.Scan(&id, &message); err != nil {
			return nil, err
		}
		out[id] = message
	}
	return out, rows.Err()
}

// OpenServiceApply is the one rule for a service reload that nothing settled
// yet, for the row a of service_apply_journal. An applied reload is done. A
// decision to restart remains open until the job records a new intent; it then
// stays in the journal as part of the history.
const OpenServiceApply = `(a.state='intended' OR (a.state='restart' AND NOT EXISTS (
	SELECT 1 FROM service_apply_journal newer
	WHERE newer.job_id=a.job_id AND newer.binding_id=a.binding_id AND newer.seq>a.seq)))`

// ClosedDeliveryHistory requires a completed delivery or a completed rollback,
// not merely an old attempt. A failed operation can still be waiting for reconciliation. Never
// let an archive discard the live connection in that case.
func ClosedDeliveryHistory(ctx context.Context, q Querier, id string, invalidated func(RetireOperation, string) bool) (bool, error) {
	var count, settled int
	err := q.QueryRowContext(ctx, `SELECT count(*), count(CASE WHEN
		(d.state='succeeded' AND d.mode IN ('deploy','import') AND d.rollback_job_id=''
			AND j.state='succeeded'
		OR d.state='rolled_back' AND d.mode='deploy' AND r.state='succeeded'
			AND r.subject_type='deployment' AND r.subject_id=d.id
			AND NOT EXISTS (SELECT 1 FROM deployment_bindings p
				WHERE p.deployment_id=d.id AND p.state NOT IN ('planned','restored')))
		AND j.subject_type='deployment' AND j.subject_id=d.id
		AND NOT EXISTS (SELECT 1 FROM jobs work
			WHERE work.subject_type='deployment' AND work.subject_id=d.id
			AND work.state IN ('queued','running','needs_attention'))
		AND NOT EXISTS (SELECT 1 FROM service_apply_journal a
			WHERE a.job_id IN (d.job_id,d.rollback_job_id) AND `+OpenServiceApply+`)
		THEN 1 END)
		FROM deployments d LEFT JOIN jobs j ON j.id=d.job_id LEFT JOIN jobs r ON r.id=d.rollback_job_id
		WHERE d.consumer_id=? AND NOT EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=d.id)`, id).
		Scan(&count, &settled)
	if err != nil || count == 0 || count != settled {
		return false, err
	}
	rows, err := q.QueryContext(ctx, `SELECT o.state,o.lease,o.expires_ms,o.job_id,o.call_key,
		COALESCE(CASE WHEN json_valid(o.operation) THEN json_extract(o.operation,'$.kind') END,''),
		o.artifact_digest IS NOT NULL,o.password_secret_id IS NOT NULL,COALESCE(o.delivery_id,''),
		CASE WHEN o.delivery_id=d.id AND o.job_id=d.job_id AND j.kind='deploy'
			AND EXISTS (SELECT 1 FROM steps WHERE job_id=j.id AND seq=0 AND name='plan')
			THEN j.id ELSE '' END
		FROM deployments d JOIN jobs j ON j.id=d.job_id
		JOIN worker_operations o ON o.delivery_id=d.id OR o.job_id=d.job_id OR (d.rollback_job_id<>'' AND o.job_id=d.rollback_job_id)
		WHERE d.consumer_id=? AND d.state IN ('succeeded','rolled_back') AND o.state<>'reported'`, id)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var op RetireOperation
		var planJob string
		if err := rows.Scan(&op.State, &op.Lease, &op.Expires, &op.JobID, &op.CallKey, &op.Kind, &op.Artifact, &op.Password, &op.DeliveryID, &planJob); err != nil {
			return false, err
		}
		if invalidated == nil || !invalidated(op, planJob) {
			return false, nil
		}
	}
	return true, rows.Err()
}

// ArchiveConsumer releases the name and connection but keeps the original
// team and identity for all historical views. Call after checking the other
// dependencies in the same transaction. The hard DELETE contract is unchanged.
func ArchiveConsumer(ctx context.Context, q Querier, id string, invalidated func(RetireOperation, string) bool) error {
	ok, err := ClosedDeliveryHistory(ctx, q, id, invalidated)
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	res, err := q.ExecContext(ctx, `UPDATE consumers
		SET removed_name=name, name='removed:'||id, paused=1, config='{}', connection_profile_id=NULL
		WHERE id=?1 AND removed_name IS NULL
		AND NOT EXISTS (SELECT 1 FROM bindings WHERE consumer_id=?1)`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrConflict
	}
	return nil
}

// DeleteConsumer keeps only a historical identity if retired deliveries
// reference the consumer. Its name becomes available again. Run in the same
// transaction as GetConsumerUse. Bindings and other deliveries still prevent
// deletion, including when both kinds of delivery exist.
func DeleteConsumer(ctx context.Context, q Querier, id string) error {
	res, err := q.ExecContext(ctx, `UPDATE consumers
		SET removed_name=name, name='removed:'||id, paused=1, config='{}', connection_profile_id=NULL
		WHERE id=?1 AND removed_name IS NULL
		AND NOT EXISTS (SELECT 1 FROM bindings WHERE consumer_id=?1)
		AND EXISTS (SELECT 1 FROM deployments WHERE consumer_id=?1)
		AND NOT EXISTS (SELECT 1 FROM deployments d WHERE d.consumer_id=?1
			AND NOT EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=d.id))`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return err
	}
	res, err = q.ExecContext(ctx, `DELETE FROM consumers WHERE id=? AND removed_name IS NULL`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ConnectionConsumerNames lists the consumers in the inventory that deliver through the connection.
func ConnectionConsumerNames(ctx context.Context, q Querier, id string) (names []string, err error) {
	rows, err := q.QueryContext(ctx, `SELECT name FROM active_consumers WHERE connection_profile_id=? ORDER BY name`, id)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}
