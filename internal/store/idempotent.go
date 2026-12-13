package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// IdempotentAnswer is what a create answered under a caller's key.
type IdempotentAnswer struct {
	RequestHash string
	Status      int
	Response    string
	Created     time.Time
}

// IdempotentLifetime is how long an answer is kept for a repeat.
const IdempotentLifetime = 24 * time.Hour

// GetIdempotentAnswer returns the answer kept under the key, if it is still
// within its lifetime at now.
func GetIdempotentAnswer(ctx context.Context, q Querier, actor, route, key string, now time.Time) (IdempotentAnswer, bool, error) {
	var a IdempotentAnswer
	var created int64
	err := q.QueryRowContext(ctx, `SELECT request_hash,status,response,created_ms FROM idempotent_answers WHERE actor=? AND route=? AND key=?`,
		actor, route, key).Scan(&a.RequestHash, &a.Status, &a.Response, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return a, false, nil
	}
	if err != nil {
		return a, false, err
	}
	a.Created = T(created)
	if now.Sub(a.Created) >= IdempotentLifetime {
		return a, false, nil
	}
	return a, true, nil
}

// PutIdempotentAnswer keeps an answer under the key (replacing an expired one)
// and removes the answers that are past their lifetime.
func PutIdempotentAnswer(ctx context.Context, q Querier, actor, route, key string, a IdempotentAnswer, now time.Time) error {
	if _, err := q.ExecContext(ctx, `DELETE FROM idempotent_answers WHERE created_ms<?`, Ms(now.Add(-IdempotentLifetime))); err != nil {
		return err
	}
	_, err := q.ExecContext(ctx, `INSERT INTO idempotent_answers(actor,route,key,request_hash,status,response,created_ms) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(actor,route,key) DO UPDATE SET request_hash=excluded.request_hash,status=excluded.status,response=excluded.response,created_ms=excluded.created_ms`,
		actor, route, key, a.RequestHash, a.Status, a.Response, Ms(now))
	return err
}
