package store

import (
	"context"
	"slices"
)

// ActivePlaces filters a delivery snapshot without changing it. Old plans
// and observations are still needed to inspect history and rollback.
func ActivePlaces(ctx context.Context, q Querier, d Deployment, places []DeploymentBinding) ([]DeploymentBinding, error) {
	rows, err := q.QueryContext(ctx, `SELECT id FROM bindings WHERE consumer_id=? AND certificate_id=?`, d.ConsumerID, d.CertificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	active := make(map[string]bool, len(places))
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		active[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(places), func(p DeploymentBinding) bool { return !active[p.BindingID] }), nil
}

// DeleteBinding removes a pairing. Deliveries keep their own copy of each place
// they changed (deployment_bindings), so their history stays as it was. The own
// maintenance window of the certificate there goes with its last place.
func DeleteBinding(ctx context.Context, q Querier, bindingID string) error {
	if _, err := q.ExecContext(ctx, `DELETE FROM delivery_windows WHERE (consumer_id,certificate_id) IN (
		SELECT b.consumer_id,b.certificate_id FROM bindings b WHERE b.id=?1 AND NOT EXISTS (
			SELECT 1 FROM bindings o WHERE o.consumer_id=b.consumer_id AND o.certificate_id=b.certificate_id AND o.id<>?1))`, bindingID); err != nil {
		return err
	}
	res, err := q.ExecContext(ctx, `DELETE FROM bindings WHERE id=?`, bindingID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// HeldPlace is a place reserved by a delivery that can still run or whose
// failed write can still require rollback.
type HeldPlace struct {
	DeploymentID, State string
}

// UnfinishedPlaces lists places held by unfinished deliveries and by failed
// deliveries that started changing the binding to a different object.
// Import-only jobs hold no place.
func UnfinishedPlaces(ctx context.Context, q Querier, consumerID, bindingID string) ([]HeldPlace, error) {
	rows, err := q.QueryContext(ctx, `SELECT d.id, p.state FROM deployments d JOIN deployment_bindings p ON p.deployment_id=d.id AND p.binding_id=?
		WHERE d.consumer_id=? AND d.mode<>'import' AND p.superseded_by=''
		  AND (d.state IN ('pending','running','rolling_back','needs_attention')
		    OR (d.state='failed' AND p.state IN (?,?,?,?)
		        AND NOT EXISTS (SELECT 1 FROM json_each(p.previous) WHERE value=d.object_name)))
		ORDER BY d.created_ms DESC`, bindingID, consumerID, BindWriting, BindBound, BindVerified, BindRestoring)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HeldPlace
	for rows.Next() {
		var h HeldPlace
		if err := rows.Scan(&h.DeploymentID, &h.State); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// DropPlannedPlace removes a place that a delivery planned but never wrote.
func DropPlannedPlace(ctx context.Context, q Querier, deploymentID, bindingID string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM deployment_bindings WHERE deployment_id=? AND binding_id=? AND state=?`, deploymentID, bindingID, BindPlanned)
	return err
}
