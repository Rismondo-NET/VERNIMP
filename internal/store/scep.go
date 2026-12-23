package store

import "context"

// SCEPProfileIDs lists every SCEP profile of a tenant database.
func SCEPProfileIDs(ctx context.Context, q Querier) ([]string, error) {
	return texts(ctx, q, "SELECT id FROM scep_profiles ORDER BY id")
}
