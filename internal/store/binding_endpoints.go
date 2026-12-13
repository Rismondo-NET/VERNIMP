package store

import (
	"context"
)

// LatestBindingPlanSQL selects the newest delivery plan containing binding b,
// ignoring imports (supply the import mode). Another binding may have a newer plan.
const LatestBindingPlanSQL = `SELECT place.rowid FROM deployments recent JOIN deployment_bindings place ON place.deployment_id=recent.id
	WHERE recent.consumer_id=b.consumer_id AND recent.certificate_id=b.certificate_id
	AND recent.mode<>? AND place.binding_id=b.id
	ORDER BY recent.created_ms DESC, recent.rowid DESC LIMIT 1`

// LatestEndpointObservationSQL selects the last result, including failures and
// rollback, for binding b, deployment place p and JSON endpoint ep. A probe
// may record the hostname as SNI when no separate server name was requested.
const LatestEndpointObservationSQL = `SELECT observed.rowid FROM observations observed
	WHERE observed.deployment_id=p.deployment_id AND observed.binding_id=b.id
	AND observed.host=json_extract(ep.value, '$.host') AND observed.port=json_extract(ep.value, '$.port')
	AND observed.sni IN (json_extract(ep.value, '$.sni'),
		COALESCE(NULLIF(json_extract(ep.value, '$.sni'), ''), json_extract(ep.value, '$.host')))
	ORDER BY observed.checked_ms DESC, observed.rowid DESC LIMIT 1`

// SetBindingEndpoints stores where a binding is verified from now on. An empty
// list is stored as one: the binding is not probed.
func SetBindingEndpoints(ctx context.Context, q Querier, bindingID string, endpoints []Endpoint) error {
	_, err := q.ExecContext(ctx, `UPDATE bindings SET endpoints=? WHERE id=?`, jsonString(orNoEndpoint(endpoints)), bindingID)
	return err
}

// SetDeploymentBindingEndpoints replaces the copy of a binding's endpoints that
// a delivery keeps, which is what its later probes read. With keepRestored, a
// place a rollback put back keeps its copy: whether that restore was proved by
// a probe is read from it.
func SetDeploymentBindingEndpoints(ctx context.Context, q Querier, deploymentID, bindingID string, endpoints []Endpoint, keepRestored bool) error {
	keep := ""
	if keepRestored {
		keep = BindRestored
	}
	_, err := q.ExecContext(ctx, `UPDATE deployment_bindings SET endpoints=? WHERE deployment_id=? AND binding_id=? AND state<>?`,
		jsonString(orNoEndpoint(endpoints)), deploymentID, bindingID, keep)
	return err
}

func orNoEndpoint(endpoints []Endpoint) []Endpoint {
	if endpoints == nil {
		return []Endpoint{}
	}
	return endpoints
}

// DeliveryAtWork reports whether a job is running on a delivery of the
// certificate to the consumer. It may have read the endpoints already: to record
// them in a plan, or to probe them and say from that what is verified. A job
// that is only queued, also between two attempts, reads them again.
func DeliveryAtWork(ctx context.Context, q Querier, consumerID, certificateID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM deployments d JOIN jobs j ON j.state='running'
		AND (j.id=d.job_id OR j.id=d.rollback_job_id OR (j.subject_type='deployment' AND j.subject_id=d.id))
		WHERE d.consumer_id=? AND d.certificate_id=? AND d.mode<>'import'`, consumerID, certificateID).Scan(&n)
	return n > 0, err
}
