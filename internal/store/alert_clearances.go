package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

// AlertRevision binds the reader's dismissal to exactly the occurrence they
// saw. The ID survives reopening and two events may share a millisecond.
func AlertRevision(reader string, a Alert) string {
	h := sha256.Sum256([]byte(JSONString([]any{reader, a.ID, a.clearRevision})))
	return hex.EncodeToString(h[:])
}

func ClearedAlerts(ctx context.Context, q Querier, reader string) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT alert_id,revision FROM alert_clearances WHERE user_id=?`, reader)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]string{}
	for rows.Next() {
		var id, rev string
		if err := rows.Scan(&id, &rev); err != nil {
			return nil, err
		}
		seen[id] = rev
	}
	return seen, rows.Err()
}

func MarkAlertCleared(ctx context.Context, q Querier, reader, id, revision string) error {
	_, err := q.ExecContext(ctx, `INSERT INTO alert_clearances(user_id,alert_id,revision) VALUES(?,?,?)
 ON CONFLICT(user_id,alert_id) DO UPDATE SET revision=excluded.revision WHERE revision<>excluded.revision`, reader, id, revision)
	return err
}
