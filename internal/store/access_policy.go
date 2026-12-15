package store

import "context"

// AccessPolicy can only restrict what the server configuration allows.
type AccessPolicy struct {
	Revision                                                               int64
	RequestsDisabled, GrantsDisabled, AdoptionDisabled, UnassignedDisabled bool
	WindowsDestinationsDisabled                                            bool
}

func GetAccessPolicy(ctx context.Context, q Querier) (AccessPolicy, error) {
	var p AccessPolicy
	err := q.QueryRowContext(ctx, `SELECT revision,requests_disabled,grants_disabled,adoption_disabled,unassigned_disabled,windows_destinations_disabled
 FROM access_policy WHERE singleton=1`).Scan(&p.Revision, &p.RequestsDisabled, &p.GrantsDisabled, &p.AdoptionDisabled,
		&p.UnassignedDisabled, &p.WindowsDestinationsDisabled)
	return p, err
}

// WindowsDestinationPolicy combines the override and its default at one revision.
// A host may only suggest a destination. This grants no delivery rights.
type WindowsDestinationPolicy struct {
	Revision int64  `json:"revision"`
	Choice   string `json:"choice"`
	Default  string `json:"default"`
	Locked   bool   `json:"locked"`
}

func GetWindowsDestinationPolicy(ctx context.Context, q Querier, id string) (WindowsDestinationPolicy, error) {
	var p WindowsDestinationPolicy
	err := q.QueryRowContext(ctx, `SELECT revision,request_destination_choice,
 CASE WHEN windows_destinations_disabled=1 THEN 'admin' ELSE 'host' END,requests_disabled
 FROM access_policy CROSS JOIN worker_hosts WHERE singleton=1 AND id=?`, id).Scan(&p.Revision, &p.Choice, &p.Default, &p.Locked)
	return p, err
}

func (p WindowsDestinationPolicy) AllowsSuggestion() bool {
	return !p.Locked && (p.Choice == "host" || p.Choice == "inherit" && p.Default == "host")
}
