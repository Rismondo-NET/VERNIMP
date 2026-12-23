package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

// PlaceTakeover identifies the terminal delivery whose read-back replaced a
// place in an earlier, inactive delivery.
type PlaceTakeover struct {
	Older, Later, Key string
}

// DeliveryTakeovers finds new takeovers, in completion order for backfill.
// Bound, verified and restored places reached read-back. A rolled-back
// delivery can also have places it read during planning and never wrote.
// A recorded empty selection ([""]) counts. Missing evidence (null or [])
// does not.
func DeliveryTakeovers(ctx context.Context, q Querier, laterID string) ([]PlaceTakeover, error) {
	query := `SELECT older.id, later.id, prior.binding_key
		FROM deployments older
		JOIN deployment_bindings prior ON prior.deployment_id=older.id AND prior.superseded_by=''
		JOIN deployments later ON later.consumer_id=older.consumer_id
			AND (later.created_ms, later.rowid)>(older.created_ms, older.rowid) AND later.updated_ms>=older.updated_ms
		JOIN deployment_bindings observed ON observed.deployment_id=later.id
			AND observed.binding_id=prior.binding_id AND observed.binding_key=prior.binding_key AND observed.superseded_by=''
		WHERE older.mode='deploy' AND older.state IN ('needs_attention','failed')
			AND NOT EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=older.id)
			AND later.mode='deploy' AND later.state IN ('succeeded','rolled_back')
			AND (observed.state IN ('bound','verified','restored')
				OR (later.state='rolled_back' AND observed.state='planned' AND json_array_length(observed.previous)>0))
			AND NOT EXISTS (SELECT 1 FROM jobs WHERE id IN (older.job_id, older.rollback_job_id) AND state IN ('queued','running'))`
	var args []any
	if laterID != "" {
		query += ` AND later.id=?`
		args = append(args, laterID)
	}
	query += ` ORDER BY later.updated_ms, later.rowid, older.rowid, prior.binding_key`
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PlaceTakeover
	for rows.Next() {
		var took PlaceTakeover
		if err := rows.Scan(&took.Older, &took.Later, &took.Key); err != nil {
			return nil, err
		}
		out = append(out, took)
	}
	return out, rows.Err()
}

// TakeOverPlace records the first authority to replace this place. An empty
// binding ID means the place was already transferred. completed is true when
// this releases the last place and terminates the older delivery.
func TakeOverPlace(ctx context.Context, q Querier, took PlaceTakeover, at time.Time) (bindingID string, completed bool, err error) {
	err = q.QueryRowContext(ctx, `UPDATE deployment_bindings SET superseded_by=?
		WHERE deployment_id=? AND binding_key=? AND superseded_by='' RETURNING binding_id`, took.Later, took.Older, took.Key).Scan(&bindingID)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	result, err := q.ExecContext(ctx, `UPDATE deployments SET state='superseded',superseded_by=?,updated_ms=?
		WHERE id=? AND state IN ('needs_attention','failed')
			AND NOT EXISTS (SELECT 1 FROM deployment_bindings WHERE deployment_id=? AND superseded_by='')`,
		took.Later, Ms(at), took.Older, took.Older)
	if err != nil {
		return "", false, err
	}
	count, err := result.RowsAffected()
	return bindingID, count == 1, err
}

// newerFinishedDelivery compares delivery order, including same-clock inserts.
// Parts of one delivery have different places, so none of them replaces another.
// Its enclosing query must name the candidate failure d.
const newerFinishedDelivery = `SELECT 1 FROM deployments later
	WHERE later.consumer_id=d.consumer_id AND later.certificate_id=d.certificate_id
		AND (later.created_ms,later.rowid)>(d.created_ms,d.rowid)
		AND NOT (later.separated_from<>'' AND later.separated_from IN (d.id,d.separated_from))
		AND later.state IN ('succeeded','rolled_back')`

// newestOfBinding holds for a failure d that is the latest attempt of a binding.
// What later deliveries did at other bindings does not settle it. It takes the
// mode of imports as a parameter.
const newestOfBinding = `SELECT 1 FROM bindings b WHERE b.consumer_id=d.consumer_id AND b.certificate_id=d.certificate_id
	AND d.mode<>'import' AND d.id=(` + LatestBindingAttemptSQL + `)`

// Only the latest completed outcome of a binding can still represent a rollback
// alert. Match rollback.Finished: a compensating rollback still reports the
// failure, while a requested rollback only needs attention for an unproved restore.
func unresolvedRollbacks(ctx context.Context, q Querier, consumerID, certificateID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT d.id,d.failure_code FROM deployments d
		WHERE d.consumer_id=? AND d.certificate_id=? AND d.state='rolled_back'
			AND d.superseded_by='' AND (NOT EXISTS (`+newerFinishedDelivery+`) OR EXISTS (`+newestOfBinding+`))`, consumerID, certificateID, "import")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids, requested := []string{}, []string{}
	for rows.Next() {
		var id, code string
		if err := rows.Scan(&id, &code); err != nil {
			return nil, err
		}
		if code == cause.RolledBackByAdmin {
			requested = append(requested, id)
		} else {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range requested {
		places, err := ListDeploymentBindings(ctx, q, id)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(places, DeploymentBinding.RestoredUnverified) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// SeparateDelivery is the delivery of one service that a host held, taken out of
// the delivery Root.
type SeparateDelivery struct {
	ID, Root, State, SupersededBy string
	BindingID, Kind               string
	Params                        map[string]string
}

// SeparateDeliveries lists them all, oldest first. There are few: one arises only
// when a service of a shared consumer is held.
func SeparateDeliveries(ctx context.Context, q Querier) ([]SeparateDelivery, error) {
	rows, err := q.QueryContext(ctx, `SELECT d.id,d.separated_from,d.state,d.superseded_by,COALESCE(p.binding_id,b.id,''),COALESCE(p.kind,b.kind,''),COALESCE(p.params,b.params,'{}')
		FROM deployments d LEFT JOIN deployment_bindings p ON p.deployment_id=d.id LEFT JOIN jobs j ON j.id=d.job_id
		LEFT JOIN bindings b ON b.id=json_extract(j.params,'$.delivery_targets') WHERE d.separated_from<>'' ORDER BY d.rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SeparateDelivery
	for rows.Next() {
		var d SeparateDelivery
		var params string
		if err := rows.Scan(&d.ID, &d.Root, &d.State, &d.SupersededBy, &d.BindingID, &d.Kind, &params); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(params), &d.Params); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// LatestUnresolvedDeliveryFailure returns the message for the shared alert.
func LatestUnresolvedDeliveryFailure(ctx context.Context, q Querier, consumerID, certificateID string) (string, bool, error) {
	id, msg, err := UnresolvedDeliveryFailure(ctx, q, consumerID, certificateID)
	return msg, id != "", err
}

// UnresolvedDeliveryFailure returns the ID and message of the failure still
// represented by the alert. Earlier failures can hold a changed place or be
// the latest attempt for a binding omitted from a later successful plan.
func UnresolvedDeliveryFailure(ctx context.Context, q Querier, consumerID, certificateID string) (string, string, error) {
	rollbacks, err := unresolvedRollbacks(ctx, q, consumerID, certificateID)
	if err != nil {
		return "", "", err
	}
	var id, message string
	// Older deployments stored the bare failure. Use the matching job outcome
	// to recover its step when refreshing one of those alerts.
	err = q.QueryRowContext(ctx, `SELECT d.id,COALESCE((
		SELECT 'step ' || json_extract(a.detail,'$.step') || ': ' || d.last_error FROM audit_log a
		WHERE d.state<>'rolled_back' AND a.object_type='job' AND a.object_id=d.job_id AND a.action IN ('job.needs_attention','job.failed')
			AND json_extract(a.detail,'$.error')=d.last_error
		ORDER BY a.seq DESC LIMIT 1
	), d.last_error) FROM deployments d
		WHERE d.consumer_id=? AND d.certificate_id=? AND (
			(d.state='rolled_back' AND d.id IN (SELECT value FROM json_each(?)))
			OR (d.state IN ('needs_attention','failed') AND (
				EXISTS (SELECT 1 FROM deployment_bindings p
					WHERE p.deployment_id=d.id AND p.state<>'planned' AND p.superseded_by=''
						AND NOT EXISTS (SELECT 1 FROM json_each(p.previous) WHERE value=d.object_name))
				OR ((NOT EXISTS (`+newerFinishedDelivery+`) OR EXISTS (`+newestOfBinding+`))
					AND NOT EXISTS (SELECT 1 FROM jobs WHERE id=d.job_id AND state='cancelled'))
			))
		)
		ORDER BY d.updated_ms DESC, d.rowid DESC LIMIT 1`, consumerID, certificateID, JSONString(rollbacks), "import").Scan(&id, &message)
	if err == sql.ErrNoRows {
		return "", "", nil
	}
	return id, message, err
}

// DeliveryFailureAlert identifies a shared alert for one consumer and certificate.
type DeliveryFailureAlert struct{ ConsumerID, CertificateID string }

// DeliveryFailureAlertsAfterCompletion finds alerts the earlier release left
// showing an older failure. Matching the saved message leaves other alerts,
// including failure reports from completed rollbacks, alone.
func DeliveryFailureAlertsAfterCompletion(ctx context.Context, q Querier, prefix string) ([]DeliveryFailureAlert, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT d.consumer_id,d.certificate_id
		FROM deployments d JOIN alerts a ON a.object_type='consumer' AND a.object_id=d.consumer_id
			AND a.condition=? || d.certificate_id AND a.state='open' AND a.message=d.last_error
		WHERE d.state IN ('needs_attention','failed') AND d.last_error<>''
			AND EXISTS (`+newerFinishedDelivery+`)
		ORDER BY d.consumer_id,d.certificate_id`, prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var alerts []DeliveryFailureAlert
	for rows.Next() {
		var alert DeliveryFailureAlert
		if err := rows.Scan(&alert.ConsumerID, &alert.CertificateID); err != nil {
			return nil, err
		}
		alerts = append(alerts, alert)
	}
	return alerts, rows.Err()
}

// NewerDeliveryInProgress covers a newer job that may be between reading and
// writing a place. A retry queued now could otherwise run after that write. Two
// parts of one delivery never have a place in common, so neither stops the other.
func NewerDeliveryInProgress(ctx context.Context, q Querier, id string) (bool, error) {
	var active bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM deployments older JOIN deployments later ON later.consumer_id=older.consumer_id
		JOIN jobs j ON j.id IN (later.job_id, later.rollback_job_id)
		WHERE older.id=? AND (later.created_ms, later.rowid)>(older.created_ms, older.rowid)
			AND later.mode='deploy' AND j.state IN ('queued','running')
			AND NOT (later.separated_from<>'' AND later.separated_from IN (older.id, older.separated_from)))`, id).Scan(&active)
	return active, err
}

// NewerPlaceConflict finds a newer write or an unfinished plan for the same
// place. A finished delivery that found its object already selected does not
// count as a write. An unfinished plan still holds the selection it read.
func NewerPlaceConflict(ctx context.Context, q Querier, deploymentID, bindingKey string) (string, error) {
	var id string
	err := q.QueryRowContext(ctx, `SELECT COALESCE((
		SELECT later.id FROM deployments older JOIN deployments later ON later.consumer_id=older.consumer_id
		JOIN deployment_bindings p ON p.deployment_id=later.id AND p.binding_key=?
		WHERE older.id=? AND (later.created_ms, later.rowid)>(older.created_ms, older.rowid)
			AND NOT EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=later.id)
			AND later.mode='deploy' AND (
				later.state IN ('needs_attention','failed','pending','running','rolling_back')
				OR (p.state<>'planned' AND NOT EXISTS (
					SELECT 1 FROM json_each(p.previous) WHERE value=later.object_name
				)))
		ORDER BY later.created_ms DESC, later.rowid DESC LIMIT 1
	), '')`, bindingKey, deploymentID).Scan(&id)
	return id, err
}

// SupersedeSeparated ends the older separate deliveries for one binding that
// stopped before they had a plan. A delivery with a plan is taken over place by
// place instead, see DeliveryTakeovers.
func SupersedeSeparated(ctx context.Context, q Querier, laterID, bindingID string, at time.Time) ([]string, error) {
	rows, err := q.QueryContext(ctx, `UPDATE deployments SET state='superseded',superseded_by=?1,updated_ms=?3 WHERE id IN (
		SELECT older.id FROM deployments older JOIN jobs j ON j.id=older.job_id JOIN deployments later ON later.id=?1
		WHERE older.separated_from<>'' AND older.consumer_id=later.consumer_id AND older.certificate_id=later.certificate_id AND older.id<>later.id
			AND (later.created_ms, later.rowid)>(older.created_ms, older.rowid)
			AND older.state IN ('needs_attention','failed') AND j.state NOT IN ('queued','running')
			AND json_extract(j.params,'$.delivery_targets')=?2
			AND NOT EXISTS (SELECT 1 FROM deployment_bindings p WHERE p.deployment_id=older.id)) RETURNING id`, laterID, bindingID, Ms(at))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
