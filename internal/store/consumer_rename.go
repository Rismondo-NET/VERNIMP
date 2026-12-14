package store

import "context"

// RenameConsumer changes the consumer's name and nothing else: its id, and so
// its bindings, deliveries, jobs, approvals, alerts and audit records, stay as
// they are. It changes the row only while the consumer still has the name the
// caller read: ErrConflict when the name changed meanwhile or another
// consumer already has the new one, ErrNotFound when the consumer is gone.
func RenameConsumer(ctx context.Context, q Querier, id, current, name string) error {
	res, err := q.ExecContext(ctx, `UPDATE consumers SET name=? WHERE id=? AND name=? AND removed_name IS NULL`, name, id, current)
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
	if _, err := GetConsumer(ctx, q, id); err != nil {
		return err
	}
	return ErrConflict
}
