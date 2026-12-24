package store

import (
	"context"
	"time"
)

// AutomaticAttempts is what the scheduler did after an initial delivery with one
// delivery: the bindings it was for, and how many attempts. Separated are the
// bindings that went on in deliveries of their own, which count for them.
type AutomaticAttempts struct {
	Targets, Separated string
	Attempts           int
}

// ListAutomaticAttempts reads them from the jobs of all deliveries of a version
// to a consumer. follows names the job parameter that only an automatic
// repetition has, resumed the one that counts the automatic continuations of a
// job, whoever started it.
func ListAutomaticAttempts(ctx context.Context, q Querier, versionID, consumerID, follows, resumed string) ([]AutomaticAttempts, error) {
	rows, err := q.QueryContext(ctx, `SELECT COALESCE(json_extract(j.params,'$.delivery_targets'),''),
		COALESCE((SELECT group_concat(json_extract(own.params,'$.delivery_targets')) FROM deployments s JOIN jobs own ON own.id=s.job_id WHERE s.separated_from=d.id),''),
		(COALESCE(json_extract(j.params,?),'')<>'')+CAST(COALESCE(json_extract(j.params,?),'0') AS INTEGER)
		FROM deployments d JOIN jobs j ON j.id=d.job_id WHERE d.version_id=? AND d.consumer_id=?`,
		"$."+follows, "$."+resumed, versionID, consumerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AutomaticAttempts
	for rows.Next() {
		var a AutomaticAttempts
		if err := rows.Scan(&a.Targets, &a.Separated, &a.Attempts); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeliveryUnsettled reports whether work for a certificate on a consumer still
// runs, or ended without a known result at a place that no later delivery took
// over. excepted is the finished delivery the caller has judged by itself, for
// places. A service that waits in a delivery of its own holds up no other place.
func DeliveryUnsettled(ctx context.Context, q Querier, consumerID, certificateID, excepted string, places []string) (bool, error) {
	var open bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM deployments d WHERE d.consumer_id=?1 AND d.certificate_id=?2
		AND NOT (d.separated_from<>'' AND EXISTS (SELECT 1 FROM jobs own WHERE own.id=d.job_id AND json_extract(own.params,'$.delivery_targets') NOT IN (SELECT value FROM json_each(?6))))
		AND (
		EXISTS (SELECT 1 FROM jobs j WHERE j.id IN (d.job_id,d.rollback_job_id) AND j.state IN ('queued','running'))
		OR EXISTS (SELECT 1 FROM deployment_bindings p WHERE p.deployment_id=d.id AND p.superseded_by='' AND p.state IN (?4,?5))
		OR (d.id<>?3 AND d.superseded_by='' AND d.state='rolling_back')))`,
		consumerID, certificateID, excepted, BindWriting, BindRestoring, JSONString(places)).Scan(&open)
	return open, err
}

// RestoredPlace is the certificate that a rollback put back at one binding. Until
// is when it ends, zero when nothing says.
type RestoredPlace struct {
	Fingerprint string
	Until       time.Time
}

// RestoredPlaces maps the bindings of a rolled back delivery to what they serve
// again: as the checks after the rollback saw it, else as the plan recorded it.
func RestoredPlaces(ctx context.Context, q Querier, deploymentID string) (map[string]RestoredPlace, error) {
	rows, err := q.QueryContext(ctx, `SELECT p.binding_id,COALESCE(o.served_not_after_ms,NULLIF(p.replaces_not_after_ms,0),0),COALESCE(NULLIF(o.served_leaf_fp,''),p.replaces_fp)
		FROM deployment_bindings p LEFT JOIN observations o ON o.rowid=(SELECT x.rowid FROM observations x
			WHERE x.deployment_id=p.deployment_id AND x.binding_id=p.binding_id AND x.purpose='rollback' AND x.error='' AND x.served_leaf_fp<>''
			ORDER BY x.checked_ms DESC,x.rowid DESC LIMIT 1)
		WHERE p.deployment_id=?`, deploymentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]RestoredPlace{}
	for rows.Next() {
		var binding, fp string
		var ms int64
		if err := rows.Scan(&binding, &ms, &fp); err != nil {
			return nil, err
		}
		place := RestoredPlace{Fingerprint: fp}
		if ms != 0 {
			place.Until = T(ms)
		}
		out[binding] = place
	}
	return out, rows.Err()
}
