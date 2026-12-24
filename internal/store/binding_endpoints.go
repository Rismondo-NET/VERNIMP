package store

import (
	"context"
)

// LatestBindingAttemptSQL selects the latest non-retired attempt for binding
// b, excluding the supplied mode. A newer delivery for a sibling alone must
// not suppress this binding's checks. A saved plan is authoritative. Before
// planning, match the exact admitted IDs, including an explicitly empty set.
// Legacy attempts with no scope and imports retain their pair-wide meaning.
const LatestBindingAttemptSQL = `SELECT recent.id FROM deployments recent
	WHERE recent.consumer_id=b.consumer_id AND recent.certificate_id=b.certificate_id
	AND recent.mode<>?
	AND NOT EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=recent.id)
	AND CASE
		WHEN recent.mode='import' THEN 1
		WHEN EXISTS (SELECT 1 FROM deployment_bindings p WHERE p.deployment_id=recent.id)
		THEN EXISTS (SELECT 1 FROM deployment_bindings p WHERE p.deployment_id=recent.id AND p.binding_id=b.id)
		ELSE COALESCE(instr(',' || (SELECT json_extract(j.params,'$.delivery_targets') FROM jobs j
			WHERE j.id=recent.job_id AND j.subject_type='deployment' AND j.subject_id=recent.id)
			|| ',', ',' || b.id || ','), 1)
	END
	ORDER BY recent.created_ms DESC, recent.rowid DESC LIMIT 1`

// LatestBindingAttempt checks the current pairing and includes an unplanned
// attempt only when it concerns this binding. Supply "" to include imports.
func LatestBindingAttempt(ctx context.Context, q Querier, b Binding, excludedMode string) (Deployment, error) {
	d, err := scanDeployment(q.QueryRowContext(ctx, `SELECT `+readDepCols+` FROM deployments d
		WHERE d.id=(SELECT (`+LatestBindingAttemptSQL+`) FROM bindings b
			WHERE b.id=? AND b.consumer_id=? AND b.certificate_id=?)`,
		excludedMode, b.ID, b.ConsumerID, b.CertificateID))
	return d, notFound(err)
}

// LatestBindingAttempts is LatestBindingAttempt for several bindings, by binding.
func LatestBindingAttempts(ctx context.Context, q Querier, bindings []Binding, excludedMode string) (map[string]Deployment, error) {
	wanted := make([][3]string, len(bindings))
	for i, b := range bindings {
		wanted[i] = [3]string{b.ID, b.ConsumerID, b.CertificateID}
	}
	rows, err := q.QueryContext(ctx, `SELECT `+readDepCols+`,newest.binding FROM (SELECT b.id AS binding,(`+LatestBindingAttemptSQL+`) AS attempt
		FROM json_each(?) wanted JOIN bindings b ON b.id=json_extract(wanted.value,'$[0]')
			AND b.consumer_id=json_extract(wanted.value,'$[1]') AND b.certificate_id=json_extract(wanted.value,'$[2]')
		) newest JOIN deployments d ON d.id=newest.attempt`, excludedMode, jsonString(wanted))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Deployment{}
	for rows.Next() {
		var binding string
		d, err := scanDeployment(rows, &binding)
		if err != nil {
			return nil, err
		}
		out[binding] = d
	}
	return out, rows.Err()
}

// LatestBindingPlanSQL selects the newest delivery plan containing binding b,
// ignoring imports (supply the import mode). Another binding may have a newer plan.
const LatestBindingPlanSQL = `SELECT place.rowid FROM deployments recent JOIN deployment_bindings place ON place.deployment_id=recent.id
	WHERE recent.consumer_id=b.consumer_id AND recent.certificate_id=b.certificate_id
	AND recent.mode<>? AND place.binding_id=b.id
	AND NOT EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=recent.id)
	ORDER BY recent.created_ms DESC, recent.rowid DESC LIMIT 1`

// DeliveredBindingSQL is true once a delivery ended at binding b with its
// certificate (supply the import mode). An import only reads what is there, and
// what a replaced device got says nothing about the new one.
const DeliveredBindingSQL = `EXISTS (SELECT 1 FROM deployments d JOIN deployment_bindings w ON w.deployment_id=d.id AND w.binding_id=b.id
		AND w.state IN ('` + BindBound + `','` + BindVerified + `') AND w.superseded_by<>'` + DeviceReplaced + `'
	WHERE d.certificate_id=b.certificate_id AND d.consumer_id=b.consumer_id AND d.mode<>?)`

// DeliveredBindings are the places of a consumer that have their certificate.
func DeliveredBindings(ctx context.Context, q Querier, consumer, importMode string) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT b.id FROM bindings b WHERE b.consumer_id=? AND `+DeliveredBindingSQL, consumer, importMode)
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

// LatestEndpointObservationSQL selects the last result, including failures and
// rollback, for binding b, deployment place p and JSON endpoint ep. A probe
// may record the hostname as SNI when no separate server name was requested.
const LatestEndpointObservationSQL = `SELECT observed.rowid FROM observations observed
	WHERE observed.deployment_id=p.deployment_id AND ` + ObservedEndpointSQL

// ObservedEndpointSQL is the part of LatestEndpointObservationSQL that does not
// say which delivery the result belongs to.
const ObservedEndpointSQL = `observed.binding_id=b.id
	AND observed.host=json_extract(ep.value, '$.host') AND observed.port=json_extract(ep.value, '$.port')
	AND observed.sni IN (json_extract(ep.value, '$.sni'),
		COALESCE(NULLIF(json_extract(ep.value, '$.sni'), ''), json_extract(ep.value, '$.host')))
	ORDER BY observed.rowid DESC LIMIT 1`

// SetBindingEndpoints stores where a binding is verified from now on. An empty
// list is stored as one: the binding is not probed.
func SetBindingEndpoints(ctx context.Context, q Querier, bindingID string, endpoints []Endpoint) error {
	_, err := q.ExecContext(ctx, `UPDATE bindings SET endpoints=? WHERE id=?`, jsonString(orNoEndpoint(endpoints)), bindingID)
	return err
}

// stateAtEndpoints is the state of a place p that gets the endpoints of the
// argument. One that was not among its own has not been probed: until the server
// has looked there, the place is bound and not verified.
func stateAtEndpoints(endpoints string) string {
	return `CASE WHEN p.state='` + BindVerified + `' AND EXISTS (SELECT 1 FROM json_each(` + endpoints + `) added
		WHERE added.value NOT IN (SELECT value FROM json_each(p.endpoints))) THEN '` + BindBound + `' ELSE p.state END`
}

// stageOfPlaces takes "verified" back from the chosen deliveries that have a
// place which is to be probed and was not verified.
func stageOfPlaces(ctx context.Context, q Querier, chosen string, args ...any) error {
	_, err := q.ExecContext(ctx, `UPDATE deployments AS d SET stage='bound',verified_ms=NULL WHERE d.stage='verified' AND `+chosen+`
		AND EXISTS (SELECT 1 FROM deployment_bindings p WHERE p.deployment_id=d.id AND p.state='`+BindBound+`' AND p.endpoints<>'[]')`, args...)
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
	if _, err := q.ExecContext(ctx, `UPDATE deployment_bindings AS p SET endpoints=?1,state=`+stateAtEndpoints("?1")+`
		WHERE p.deployment_id=?2 AND p.binding_id=?3 AND p.state<>?4`, jsonString(orNoEndpoint(endpoints)), deploymentID, bindingID, keep); err != nil {
		return err
	}
	return stageOfPlaces(ctx, q, `d.id=?`, deploymentID)
}

// RefreshExposedBindingEndpoints updates just the earlier plan that became
// current for each still-paired place. Restored places keep their probe evidence.
func RefreshExposedBindingEndpoints(ctx context.Context, q Querier, retiredID string, editableKinds []string) error {
	if _, err := q.ExecContext(ctx, `UPDATE deployment_bindings AS p SET endpoints=b.endpoints,state=`+stateAtEndpoints("b.endpoints")+`
		FROM bindings b JOIN deployments retired ON retired.consumer_id=b.consumer_id AND retired.certificate_id=b.certificate_id
		JOIN deployment_bindings stopped ON stopped.deployment_id=retired.id AND stopped.binding_id=b.id
		JOIN deployments prior ON prior.consumer_id=b.consumer_id AND prior.certificate_id=b.certificate_id
			AND (prior.created_ms,prior.rowid)<(retired.created_ms,retired.rowid)
		WHERE retired.id=? AND b.kind IN (SELECT value FROM json_each(?))
			AND p.rowid=(`+LatestBindingPlanSQL+`) AND p.deployment_id=prior.id
			AND p.kind=b.kind AND p.state<>? AND p.superseded_by='' AND p.endpoints<>b.endpoints`,
		retiredID, jsonString(editableKinds), "import", BindRestored); err != nil {
		return err
	}
	return stageOfPlaces(ctx, q, `(d.consumer_id,d.certificate_id)=(SELECT consumer_id,certificate_id FROM deployments WHERE id=?)`, retiredID)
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
