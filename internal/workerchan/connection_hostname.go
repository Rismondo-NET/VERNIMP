package workerchan

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ConnectionHostname is the DNS name the host behind a connection enrolled
// with, empty when no host has the connection. It is the name the host
// proved at enrollment, whatever state the host is in now.
func ConnectionHostname(ctx context.Context, q store.Querier, connectionID string) (string, error) {
	var hostname string
	err := q.QueryRowContext(ctx, `SELECT hostname FROM worker_hosts WHERE connection_id=?`, connectionID).Scan(&hostname)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return hostname, err
}
