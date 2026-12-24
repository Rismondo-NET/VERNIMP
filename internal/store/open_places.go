package store

import (
	"context"
	"encoding/json"
)

// OpenPlace is one service on a host that a delivery has not finished.
type OpenPlace struct {
	Adapter, HostID, Hostname, Kind string
	Params                          map[string]string
}

// OpenPlaces lists what a delivery did not reach on the host behind it. It is
// empty for a target that no agent reports for. A delivery that its host held
// before there was a plan still knows its one service.
func OpenPlaces(ctx context.Context, q Querier, deployment string) ([]OpenPlace, error) {
	rows, err := q.QueryContext(ctx, `SELECT c.adapter,h.id,h.hostname,x.kind,x.params FROM (
			SELECT p.rowid n,p.kind,p.params FROM deployment_bindings p WHERE p.deployment_id=?1 AND p.state<>'verified' AND p.superseded_by=''
			UNION ALL SELECT 0,b.kind,b.params FROM deployments d JOIN jobs j ON j.id=d.job_id JOIN bindings b ON b.id=json_extract(j.params,'$.delivery_targets')
				WHERE d.id=?1 AND NOT EXISTS (SELECT 1 FROM deployment_bindings p WHERE p.deployment_id=?1)) x
		JOIN deployments d ON d.id=?1 JOIN consumers c ON c.id=d.consumer_id
		JOIN worker_hosts h ON h.connection_id=c.connection_profile_id ORDER BY x.n`, deployment)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OpenPlace
	for rows.Next() {
		var p OpenPlace
		var params string
		if err := rows.Scan(&p.Adapter, &p.HostID, &p.Hostname, &p.Kind, &params); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(params), &p.Params); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
