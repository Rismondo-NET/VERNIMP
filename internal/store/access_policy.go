package store

import "context"

// AccessPolicy can only restrict what the server configuration allows.
type AccessPolicy struct {
	Revision                                                               int64
	RequestsDisabled, GrantsDisabled, AdoptionDisabled, UnassignedDisabled bool
}

func GetAccessPolicy(ctx context.Context, q Querier) (AccessPolicy, error) {
	var p AccessPolicy
	err := q.QueryRowContext(ctx, `SELECT revision,requests_disabled,grants_disabled,adoption_disabled,unassigned_disabled FROM access_policy WHERE singleton=1`).Scan(&p.Revision, &p.RequestsDisabled, &p.GrantsDisabled, &p.AdoptionDisabled, &p.UnassignedDisabled)
	return p, err
}
