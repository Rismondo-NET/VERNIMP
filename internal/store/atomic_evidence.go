package store

import (
	"context"
)

// ClaimBindingEvidence records an attempt before the pre-write inventory so a
// crash or a retry cannot repeat it. A NULL sample means the attempt did not
// finish; it must not be interpreted as no related applications.
func ClaimBindingEvidence(ctx context.Context, q Querier, id string) (bool, error) {
	res, err := q.ExecContext(ctx, `INSERT INTO deployment_binding_evidence(deployment_id) VALUES(?) ON CONFLICT DO NOTHING`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func SetBindingEvidence(ctx context.Context, q Querier, id, sample string) error {
	_, err := q.ExecContext(ctx, `UPDATE deployment_binding_evidence SET sample=? WHERE deployment_id=?`, sample, id)
	return err
}

func GetBindingEvidence(ctx context.Context, q Querier, id string) (string, error) {
	var sample string
	err := q.QueryRowContext(ctx, `SELECT COALESCE(sample,'') FROM deployment_binding_evidence WHERE deployment_id=?`, id).Scan(&sample)
	return sample, err
}
