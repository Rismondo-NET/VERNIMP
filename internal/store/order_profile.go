package store

import (
	"context"
	"time"
)

// DNSCredentialSince is when the credential a DNS profile uses now was stored.
func DNSCredentialSince(ctx context.Context, q Querier, profileID string) (time.Time, error) {
	var ms int64
	err := q.QueryRowContext(ctx, `SELECT s.created_ms FROM dns_profiles p JOIN secrets s ON s.id=p.credential_secret_id WHERE p.id=?`, profileID).Scan(&ms)
	return T(ms), notFound(err)
}
