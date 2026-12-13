package deploy

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// UnresolvedAtomicWrite names the older job whose write may still take effect
// at one of these places. Keep using the canonical place key even if a binding
// is later paired again under another ID or another consumer.
func UnresolvedAtomicWrite(ctx context.Context, q store.Querier, connection string, places []adapters.Binding, ignoreUpload, ignoreRestore string) (*engine.Parked, error) {
	if len(places) == 0 {
		return nil, nil
	}
	keys := make(map[string]bool, len(places))
	for _, place := range places {
		keys[place.Key()] = true
	}
	rows, err := q.QueryContext(ctx, `SELECT p.binding_key, CASE WHEN p.state=? THEN COALESCE(NULLIF(d.rollback_job_id,''),d.job_id) ELSE d.job_id END
		FROM deployment_bindings p
		JOIN deployments d ON d.id=p.deployment_id
		JOIN consumers c ON c.id=d.consumer_id
		WHERE c.connection_profile_id=? AND p.superseded_by='' AND ((p.state=? AND d.id<>?) OR (p.state=? AND d.id<>?))
		ORDER BY d.created_ms, d.id, p.binding_key`, store.BindRestoring, connection, store.BindWriting, ignoreUpload, store.BindRestoring, ignoreRestore)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, job string
		if err := rows.Scan(&key, &job); err != nil {
			return nil, err
		}
		if keys[key] {
			why := cause.Cause{Code: cause.PriorAtomicUploadUnresolved, Evidence: map[string]any{"job": job, "binding": key}}
			return &engine.Parked{
				Code:     why.Code,
				Reason:   cause.Sentence(why, false),
				Evidence: why.Evidence,
			}, nil
		}
	}
	return nil, rows.Err()
}

func (d *Deployer) checkPriorAtomicWrite(ctx context.Context, s subject, places []adapters.Binding, ignoreUpload, ignoreRestore string) error {
	if !s.adapter.Manifest().Capabilities.EventuallyConsistentReadBack {
		return nil
	}
	hold, err := UnresolvedAtomicWrite(ctx, d.DB.SQL(), s.conn.ID, places, ignoreUpload, ignoreRestore)
	if err != nil {
		return err
	}
	if hold != nil {
		return hold
	}
	return nil
}
