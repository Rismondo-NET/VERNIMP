package store

import (
	"context"
	"database/sql"
)

// CheckNoSplitAttempt checks ordinary startup and recovery in one snapshot.
// A terminal row still requires a separate supervisor decision. Only upgrades
// and older archives may predate migration 0103. Later migrations may have
// shipped independently, so the highest installed version is not evidence.
func CheckNoSplitAttempt(ctx context.Context, tx *sql.Tx, legacy bool) error {
	if ctx == nil || ctx.Err() != nil || tx == nil {
		return ErrConflict
	}
	var history, register bool
	rows, err := tx.QueryContext(ctx, `SELECT name,type FROM main.sqlite_schema
		WHERE name COLLATE NOCASE IN ('schema_migrations','split_attempts')`)
	if err != nil {
		return ErrConflict
	}
	defer rows.Close()
	for rows.Next() {
		var name, kind string
		if rows.Scan(&name, &kind) != nil || kind != "table" {
			return ErrConflict
		}
		switch name {
		case "schema_migrations":
			history = true
		case "split_attempts":
			register = true
		default:
			return ErrConflict
		}
	}
	if rows.Err() != nil || rows.Close() != nil {
		return ErrConflict
	}
	if !history {
		if legacy && !register && ctx.Err() == nil {
			return nil
		}
		return ErrConflict
	}
	var count, matching int
	if tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE typeof(version)='integer'
		AND name COLLATE BINARY='0103_split_attempts.sql') FROM main.schema_migrations WHERE version=103`).Scan(&count, &matching) != nil {
		return ErrConflict
	}
	if legacy && count == 0 && !register && ctx.Err() == nil {
		return nil
	}
	var empty bool
	if count != 1 || matching != 1 || !register ||
		tx.QueryRowContext(ctx, "SELECT NOT EXISTS(SELECT 1 FROM main.split_attempts)").Scan(&empty) != nil || !empty || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}
