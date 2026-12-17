package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ConsoleSelection is a version the console serves for one host name.
type ConsoleSelection struct {
	Name, Fingerprint, VersionID string
	Selected                     time.Time
}

// ListConsoleSelections lists what the console serves besides the certificate
// of the internal CA, by name.
func ListConsoleSelections(ctx context.Context, q Querier) ([]ConsoleSelection, error) {
	rows, err := q.QueryContext(ctx, `SELECT name,fingerprint,version_id,selected_ms FROM console_selections ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConsoleSelection
	for rows.Next() {
		var s ConsoleSelection
		var ms int64
		if err := rows.Scan(&s.Name, &s.Fingerprint, &s.VersionID, &ms); err != nil {
			return nil, err
		}
		s.Selected = T(ms)
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetConsoleSelection reads the selection of one name; ErrNotFound when the
// name is served by the internal CA.
func GetConsoleSelection(ctx context.Context, q Querier, name string) (ConsoleSelection, error) {
	var s ConsoleSelection
	var ms int64
	err := q.QueryRowContext(ctx, `SELECT name,fingerprint,version_id,selected_ms FROM console_selections WHERE name=?`, name).Scan(&s.Name, &s.Fingerprint, &s.VersionID, &ms)
	s.Selected = T(ms)
	return s, notFound(err)
}

// SetConsoleSelection makes the console serve the version for the name.
func SetConsoleSelection(ctx context.Context, q Querier, s ConsoleSelection) error {
	_, err := q.ExecContext(ctx, `INSERT INTO console_selections(name,fingerprint,version_id,selected_ms) VALUES(?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET fingerprint=excluded.fingerprint, version_id=excluded.version_id, selected_ms=excluded.selected_ms`,
		s.Name, s.Fingerprint, s.VersionID, Ms(s.Selected))
	return err
}

// DeleteConsoleSelection returns the name to the internal CA's certificate.
func DeleteConsoleSelection(ctx context.Context, q Querier, name string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM console_selections WHERE name=?`, name)
	return err
}

// VersionByFingerprint finds the version whose leaf has the fingerprint. When a
// certificate was stored twice, for example imported again after its first
// entry was deleted, one that still has its key comes first, then the newest.
func VersionByFingerprint(ctx context.Context, q Querier, fingerprint string) (Version, error) {
	v, err := scanVersion(q.QueryRowContext(ctx, `SELECT `+verCols+` FROM versions WHERE fingerprint=? ORDER BY key_secret_id='', rowid DESC LIMIT 1`, fingerprint))
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrNotFound
	}
	return v, err
}
