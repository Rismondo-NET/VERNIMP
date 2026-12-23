package store

import (
	"context"
	"database/sql"
	"time"
)

// SetCertificateRenewBefore changes the days before expiry at which a
// certificate renews while they still are the ones the caller saw. Zero is
// automatic timing. ErrConflict means they changed in the meantime.
func SetCertificateRenewBefore(ctx context.Context, q Querier, id string, current, days int) error {
	res, err := q.ExecContext(ctx, `UPDATE certificates SET renew_before_days=? WHERE id=? AND renew_before_days=?`, days, id, current)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrConflict
	}
	return nil
}

// SetRenewalShare changes the default renewal time while it still is the one
// the caller saw and replaces the holds of the previous change. holds names
// the versions the change makes due and when each may be ordered.
func SetRenewalShare(ctx context.Context, tx *sql.Tx, current, share int, holds map[string]time.Time) error {
	res, err := tx.ExecContext(ctx, `UPDATE policy SET renewal_share=NULLIF(?,0) WHERE id=1 AND COALESCE(renewal_share,0)=?`, share, current)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrConflict
	}
	if _, err := tx.ExecContext(ctx, `UPDATE versions SET renewal_hold_ms=NULL WHERE renewal_hold_ms IS NOT NULL`); err != nil {
		return err
	}
	for id, until := range holds {
		if _, err := tx.ExecContext(ctx, `UPDATE versions SET renewal_hold_ms=? WHERE id=?`, Ms(until), id); err != nil {
			return err
		}
	}
	return nil
}
