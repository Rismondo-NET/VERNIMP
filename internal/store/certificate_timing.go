package store

import "context"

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
