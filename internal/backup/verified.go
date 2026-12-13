package backup

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// LastVerifiedAt reports the last authenticated backup creation recorded by
// this instance. The record does not attest that an archive still exists.
func LastVerifiedAt(ctx context.Context, q store.Querier) (time.Time, error) {
	var created string
	err := q.QueryRowContext(ctx, `SELECT json_extract(detail,'$.created_at') FROM audit_log
        WHERE action='backup.created' AND object_type='instance'
            AND object_id=(SELECT instance_id FROM instance WHERE id=1)
            AND json_extract(detail,'$.authenticated')=1
        ORDER BY seq DESC LIMIT 1`).Scan(&created)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, created)
}
