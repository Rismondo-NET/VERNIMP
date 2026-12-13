package store

import (
	"context"
	"database/sql"
	"errors"
)

const (
	ManualTrustUnassessed       = "unassessed"
	ManualTrustEnvironment      = "environment_trusted"
	ManualTrustSystem           = "system_trusted"
	ManualTrustUntrusted        = "untrusted"
	ManualTrustRootsUnavailable = "system_roots_unavailable"
)

type ManualVersionTrust struct {
	ChainTrust            string `json:"chainTrust"`
	UntrustedAcknowledged bool   `json:"untrustedAcknowledged"`
}

func GetManualVersionTrust(ctx context.Context, q Querier, versionID string) (ManualVersionTrust, error) {
	var trust ManualVersionTrust
	err := q.QueryRowContext(ctx, `SELECT chain_trust,untrusted_acknowledged FROM manual_certificate_requests WHERE version_id=?`,
		versionID).Scan(&trust.ChainTrust, &trust.UntrustedAcknowledged)
	if errors.Is(err, sql.ErrNoRows) {
		return ManualVersionTrust{ChainTrust: ManualTrustUnassessed}, nil
	}
	return trust, err
}

func ListManualVersionTrust(ctx context.Context, q Querier, certificateID string) (map[string]ManualVersionTrust, error) {
	rows, err := q.QueryContext(ctx, `SELECT version_id,chain_trust,untrusted_acknowledged FROM manual_certificate_requests
		WHERE certificate_id=? AND version_id IS NOT NULL`, certificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ManualVersionTrust{}
	for rows.Next() {
		var id string
		var trust ManualVersionTrust
		if err := rows.Scan(&id, &trust.ChainTrust, &trust.UntrustedAcknowledged); err != nil {
			return nil, err
		}
		out[id] = trust
	}
	return out, rows.Err()
}
