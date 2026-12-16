package store

import "context"

// BindingSwitches lists all switched pairings on the consumer, including
// released ones. Their new IDs remain part of single-use delivery approvals.
func BindingSwitches(ctx context.Context, q Querier, consumerID, certificateID string) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT b.id,s.pending FROM bindings b JOIN binding_switches s ON s.binding_id=b.id
 WHERE b.consumer_id=? AND (?='' OR b.certificate_id=?)`, consumerID, certificateID, certificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		var pending bool
		if err := rows.Scan(&id, &pending); err != nil {
			return nil, err
		}
		out[id] = pending
	}
	return out, rows.Err()
}
