package store

import "context"

// RenameCertificate updates the display name while it still matches the
// caller's current name. A duplicate or stale name returns ErrConflict.
func RenameCertificate(ctx context.Context, q Querier, id, current, name string) error {
	res, err := q.ExecContext(ctx, `UPDATE certificates SET name=? WHERE id=? AND name=?`, name, id, current)
	if IsUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	if _, err := GetCertificate(ctx, q, id); err != nil {
		return err
	}
	return ErrConflict
}
