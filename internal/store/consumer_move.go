package store

import "context"

// ConsumerHasDeliveryHistory includes attempts retired before a write. An
// attempt may no longer prevent removal, but it still names the old target.
func ConsumerHasDeliveryHistory(ctx context.Context, q Querier, id string) (bool, error) {
	var history bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM deployments WHERE consumer_id=?)`, id).Scan(&history)
	return history, err
}
