package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type IssuingCRLFailure struct {
	Attempts int
	Next     time.Time
	Message  string
}

func ReadIssuingCRLFailure(ctx context.Context, q Querier, keyID string) (IssuingCRLFailure, error) {
	var out IssuingCRLFailure
	var next sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT attempts,next_retry_ms,last_error FROM issuing_ca_crl_failures WHERE key_secret_id=?`,
		keyID).Scan(&out.Attempts, &next, &out.Message)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	out.Next = FromNullMs(next)
	return out, err
}

func RecordIssuingCRLFailure(ctx context.Context, q Querier, keyID, caID string, f IssuingCRLFailure) error {
	var next any
	if !f.Next.IsZero() {
		next = Ms(f.Next)
	}
	_, err := q.ExecContext(ctx, `INSERT INTO issuing_ca_crl_failures(key_secret_id,ca_profile_id,attempts,next_retry_ms,last_error)
		VALUES(?,?,?,?,?) ON CONFLICT(key_secret_id) DO UPDATE SET attempts=excluded.attempts,
		next_retry_ms=excluded.next_retry_ms,last_error=excluded.last_error`, keyID, caID, f.Attempts, next, f.Message)
	return err
}

func ClearIssuingCRLFailure(ctx context.Context, q Querier, keyID string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM issuing_ca_crl_failures WHERE key_secret_id=?`, keyID)
	return err
}

func IssuingCRLPublicationParked(ctx context.Context, q Querier, caID string) (bool, error) {
	var parked bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM issuing_ca_crl_failures
		WHERE ca_profile_id=? AND next_retry_ms IS NULL)`, caID).Scan(&parked)
	return parked, err
}

func RetryParkedIssuingCRLs(ctx context.Context, q Querier, caID string) (int64, error) {
	result, err := q.ExecContext(ctx, `DELETE FROM issuing_ca_crl_failures WHERE ca_profile_id=? AND next_retry_ms IS NULL`, caID)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
