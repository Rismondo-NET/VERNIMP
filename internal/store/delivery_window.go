package store

import (
	"context"
	"database/sql"
	"errors"
)

// DeliveryPair is one certificate on one system. All its places there are
// delivered in one change.
type DeliveryPair struct{ ConsumerID, CertificateID string }

// PairWindow is the own maintenance window of a certificate on a system as
// stored, empty when it follows the system. Read it through lifecycle.ScheduleIn.
func PairWindow(ctx context.Context, q Querier, p DeliveryPair) (string, error) {
	var schedule string
	err := q.QueryRowContext(ctx, `SELECT schedule FROM delivery_windows WHERE consumer_id=? AND certificate_id=?`, p.ConsumerID, p.CertificateID).Scan(&schedule)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return schedule, err
}

// PairWindows are the own windows of all pairs that have one.
func PairWindows(ctx context.Context, q Querier) (map[DeliveryPair]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT consumer_id,certificate_id,schedule FROM delivery_windows`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[DeliveryPair]string{}
	for rows.Next() {
		var p DeliveryPair
		var schedule string
		if err := rows.Scan(&p.ConsumerID, &p.CertificateID, &schedule); err != nil {
			return nil, err
		}
		out[p] = schedule
	}
	return out, rows.Err()
}

// SetPairWindow stores the own window of a pair. Empty lets it follow its system.
func SetPairWindow(ctx context.Context, q Querier, p DeliveryPair, schedule string) error {
	if schedule == "" {
		_, err := q.ExecContext(ctx, `DELETE FROM delivery_windows WHERE consumer_id=? AND certificate_id=?`, p.ConsumerID, p.CertificateID)
		return err
	}
	_, err := q.ExecContext(ctx, `INSERT INTO delivery_windows(consumer_id,certificate_id,schedule) VALUES(?,?,?)
		ON CONFLICT(consumer_id,certificate_id) DO UPDATE SET schedule=excluded.schedule`, p.ConsumerID, p.CertificateID, schedule)
	return err
}
