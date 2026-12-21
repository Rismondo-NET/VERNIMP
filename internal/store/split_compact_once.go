package store

import (
	"context"
	"database/sql"
)

// CompactSplitCell performs one offline checkpoint/VACUUM/checkpoint on F.
// Only the caller that just reserved this effect may call it, holding exclusive
// offline locks continuously and verifying the path, schema and evidence. Use a
// dedicated OpenExisting writer and close it on every outcome. An error can mean
// a partial effect: never replay, even after reopening. The handle guard cannot
// replace the durable reservation. Success still requires independent closed-file
// checks, fresh query-only readback, audit verification and a receipt by the caller.
func CompactSplitCell(ctx context.Context, db *DB, role DatabaseRole, cellID, attemptID, approvalID string) (err error) {
	if db == nil || db.sql == nil || !db.compactStarted.CompareAndSwap(false, true) ||
		ctx == nil || ctx.Err() != nil || db.path == "" || role.Role != "tenant" || role.Preparing {
		return ErrConflict
	}
	// Do not queue behind a borrowed connection or choose among pool members.
	if s := db.sql.Stats(); s.OpenConnections != 1 || s.Idle != 1 {
		return ErrConflict
	}
	conn, err := db.sql.Conn(ctx)
	if err != nil {
		return ErrConflict
	}
	defer func() {
		if conn.Close() != nil || ctx.Err() != nil {
			err = ErrConflict
		}
	}()
	if _, err := conn.ExecContext(ctx, `PRAGMA busy_timeout=0`); err != nil {
		return ErrConflict
	}

	// End each inspection before the effect. Only the caller's offline locks
	// can exclude other writers across these SQLite transaction boundaries.
	ready := func() bool {
		if !splitCompactWriter(ctx, conn) {
			return false
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return false
		}
		ok := splitCompactBound(ctx, tx, role, cellID, attemptID, approvalID) && splitCompactIntegrity(ctx, tx)
		return tx.Rollback() == nil && ok && ctx.Err() == nil
	}
	checkpoint := func() bool {
		var r [3]int
		return ready() && conn.QueryRowContext(ctx, `PRAGMA main.wal_checkpoint(TRUNCATE)`).Scan(&r[0], &r[1], &r[2]) == nil && r == [3]int{}
	}
	if !checkpoint() || !ready() {
		return ErrConflict
	}
	if _, err := conn.ExecContext(ctx, `VACUUM main`); err != nil || !checkpoint() {
		return ErrConflict
	}
	return nil
}

// Check the dedicated connection before OpenExisting's BEGIN IMMEDIATE can
// reserve a write lock on a non-WAL file or an attached database.
func splitCompactWriter(ctx context.Context, conn *sql.Conn) bool {
	// Inspect deferral before a journal-mode query can end an implicit
	// transaction and reset the flag on a reused connection.
	var deferred bool
	var journal string
	if conn.QueryRowContext(ctx, `PRAGMA defer_foreign_keys`).Scan(&deferred) != nil || deferred ||
		conn.QueryRowContext(ctx, `PRAGMA main.journal_mode`).Scan(&journal) != nil || journal != "wal" {
		return false
	}
	for _, check := range []struct {
		query string
		want  int
	}{
		{`PRAGMA busy_timeout`, 0},
		{`PRAGMA query_only`, 0},
		{`PRAGMA read_uncommitted`, 0},
		{`PRAGMA trusted_schema`, 0},
		{`PRAGMA writable_schema`, 0},
		{`PRAGMA main.synchronous`, 2}, // FULL
		{`PRAGMA main.secure_delete`, 1},
		{`PRAGMA foreign_keys`, 1},
		{`SELECT count(*) FROM main.pragma_database_list WHERE name NOT IN ('main','temp')`, 0},
	} {
		var got int
		if conn.QueryRowContext(ctx, check.query).Scan(&got) != nil || got != check.want {
			return false
		}
	}
	return true
}
