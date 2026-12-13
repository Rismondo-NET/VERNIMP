package store

import "context"

type IssuingRootAnchor struct {
	Environment string
	DER         []byte
}

func IssuingLocalRootAnchors(ctx context.Context, q Querier) ([]IssuingRootAnchor, error) {
	rows, err := q.QueryContext(ctx, `SELECT p.environment,g.cert_der
		FROM issuing_ca_generations AS g JOIN issuing_ca_profiles AS i ON i.ca_profile_id=g.ca_profile_id
		JOIN ca_profiles AS p ON p.id=i.ca_profile_id WHERE i.kind='root' AND p.environment IN ('lab','staging')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IssuingRootAnchor
	for rows.Next() {
		var anchor IssuingRootAnchor
		if err := rows.Scan(&anchor.Environment, &anchor.DER); err != nil {
			return nil, err
		}
		out = append(out, anchor)
	}
	return out, rows.Err()
}

func SetIssuingCAEnvironment(ctx context.Context, q Querier, id, environment string) error {
	_, err := q.ExecContext(ctx, `UPDATE ca_profiles SET environment=? WHERE id=? AND source=?`, environment, id, CASourceVernimp)
	return err
}
