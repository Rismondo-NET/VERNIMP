package audit

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CheckDirectoryWithdrawalHistoryTx checks a strictly earlier observation in a
// fresh query-only cell transaction. For an unchanged head use CheckDirectoryWithdrawalTx.
// The caller authenticates both cell heads and the platform order independently;
// this historical check says nothing about current access.
func CheckDirectoryWithdrawalHistoryTx(ctx context.Context, tx *sql.Tx, current, observed Head, order DirectoryWithdrawalOrder) error {
	if observed.Seq < 1 || observed.Seq >= current.Seq || int64(observed.Rows) != observed.Seq ||
		observed.Hash == GenesisHash || !directoryHash.MatchString(observed.Hash) {
		return store.ErrConflict
	}
	// This verifies the exact end, contiguous sequence from 1, and uniqueness
	// across the entire snapshot, including conflicting claims in the suffix.
	if err := CheckDirectoryWithdrawalTx(ctx, tx, current, order); err != nil {
		return err
	}
	var anchored string
	if tx.QueryRowContext(ctx, `SELECT hash FROM main.audit_log WHERE seq=?`, observed.Seq).Scan(&anchored) != nil || anchored != observed.Hash {
		return store.ErrConflict
	}
	// The observed head may itself be a later, unrelated event. Locate the
	// unique matching order at or before it using the same typed decoder.
	const query = `SELECT detail FROM main.audit_log WHERE seq<=? AND action COLLATE BINARY=? AND object_id COLLATE BINARY=?`
	rows, err := tx.QueryContext(ctx, query, observed.Seq, directoryWithdrawalAction, order.UserID)
	if err != nil {
		return store.ErrConflict
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil {
			return store.ErrConflict
		}
		got, ok := parseDirectoryWithdrawal(order.UserID, raw)
		if !ok {
			return store.ErrConflict
		}
		if got == order {
			found = true
		}
	}
	if rows.Err() != nil || rows.Close() != nil || !found || ctx.Err() != nil {
		return store.ErrConflict
	}
	return nil
}
