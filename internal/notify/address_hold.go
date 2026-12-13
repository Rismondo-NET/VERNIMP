package notify

import (
	"context"
	"database/sql"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// BeginPrivateAddressHolds records when the server first observes each hold.
// The original timestamp survives subsequent passes and restarts.
func (s *Service) BeginPrivateAddressHolds(ctx context.Context) error {
	_, err := s.db.SQL().ExecContext(ctx, `UPDATE notification_channels SET private_addresses_held_since_ms=?
		WHERE deleted=0 AND private_addresses_pending=1 AND private_addresses_held_since_ms IS NULL`, store.Ms(s.clk.Now()))
	return err
}

// releaseAddressHold expires and releases the backlog in the transaction that
// clears the channel's pending flag.
func (s *Service) releaseAddressHold(ctx context.Context, tx *sql.Tx, actor, id string) error {
	var since sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT private_addresses_held_since_ms FROM notification_channels WHERE id=?`, id).Scan(&since); err != nil {
		return err
	}
	if !since.Valid {
		return nil
	}
	// A restored or interrupted send can still be marked sending. Recover
	// its outcome before deciding whether any replay belongs on the queue.
	if err := s.recoverSending(ctx, tx, `WHERE state='sending' AND channel_id=?`, id); err != nil {
		return err
	}
	now := s.clk.Now()
	cutoff := store.Ms(now.Add(-24 * time.Hour))
	if since.Int64 < cutoff {
		const reason = "held too long"
		result, err := jsonText(Result{State: Cancelled, Steps: []Step{},
			Cause: &MessageCause{Code: "notification_held_too_long", Severity: "info", Summary: reason}})
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET state='cancelled',next_ms=NULL,updated_ms=?,result=?
			WHERE channel_id=? AND next_ms IS NOT NULL AND created_ms<?`, store.Ms(now), result, id, cutoff)
		if err != nil {
			return err
		}
		count, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if count != 0 {
			if err := s.aud.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "notification.address_hold.expired",
				ObjectType: "notification_channel", ObjectID: id, Detail: map[string]any{"count": count, "reason": reason}}); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET released_from_address_hold=1
		WHERE channel_id=? AND next_ms IS NOT NULL`, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE notification_channels SET private_addresses_held_since_ms=NULL WHERE id=?`, id)
	return err
}
