package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// CheckSplitInventory checks the combined source's main tables and the split
// plan's empty-source requirements in the caller's transaction. It does not
// verify schema definitions, migration history or readiness to migrate.
func CheckSplitInventory(ctx context.Context, tx *sql.Tx) error {
	unavailable := errors.New("store: split inventory unavailable")
	mismatch := errors.New("store: unexpected split table inventory")
	if err := checkSplitTableNames(ctx, tx); err != nil {
		return err
	}

	// Only compiled-in identifiers with an explicit plan enter SQL.
	for name := range tableClasses {
		action, ok := SplitTablePlan(name)
		if !ok || action == 0 {
			return mismatch
		}
		// Cached group answers of a combined installation are discarded. A new
		// platform or tenant file never starts with any.
		if name == "platform_verified_groups" && !inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.platform_verified_groups)`) &&
			!inactiveCheck(ctx, tx, `SELECT EXISTS(SELECT 1 FROM main.database_role WHERE role='combined' AND preparing=0)`) {
			return mismatch
		}
		if action != SplitNewPlatform && action != SplitRequireEmpty {
			continue
		}
		var occupied bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main."`+name+`")`).Scan(&occupied); err != nil {
			return unavailable
		}
		if occupied {
			return errors.New("store: split metadata already present")
		}
	}
	return ctx.Err()
}

// UnknownSplitTables names the tables whose ownership after the conversion
// this release does not know.
func UnknownSplitTables(ctx context.Context, tx *sql.Tx) ([]string, error) {
	return unknownNames(ctx, tx, `SELECT name FROM main.sqlite_schema WHERE type='table' ORDER BY name`, func(name string) bool {
		_, ok := SplitTablePlan(name)
		return ok
	})
}

// MissingCertificates names certificates that the history shows with a version
// and that are gone although no deletion was recorded. Deletions by people and
// by the retention both leave a record, so anything else is lost data.
func MissingCertificates(ctx context.Context, tx *sql.Tx) ([]string, error) {
	return unknownNames(ctx, tx, `SELECT DISTINCT object_id FROM main.audit_log
		WHERE object_type='certificate' AND outcome='ok' AND action IN ('version.issued','version.imported','version.manual_uploaded')
		AND object_id NOT IN (SELECT id FROM main.certificates)
		AND object_id NOT IN (SELECT object_id FROM main.audit_log WHERE object_type='certificate' AND action='certificate.deleted' AND outcome='ok')
		ORDER BY object_id`, func(string) bool { return false })
}

func unknownNames(ctx context.Context, tx *sql.Tx, query string, known func(string) bool) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		if !known(name) {
			out = append(out, name)
		}
	}
	return out, rows.Err()
}

func checkSplitTableNames(ctx context.Context, tx *sql.Tx) error {
	unavailable := errors.New("store: split inventory unavailable")
	mismatch := errors.New("store: unexpected split table inventory")
	if tx == nil || ctx == nil {
		return unavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Include SQLite-managed tables (notably sqlite_sequence). TEMP and
	// attached databases must neither supply nor shadow source tables.
	rows, err := tx.QueryContext(ctx, `SELECT name, typeof(name)='text' FROM main.sqlite_schema WHERE type='table'`)
	if err != nil {
		return unavailable
	}
	defer rows.Close()
	seen := make(map[string]bool, len(tableClasses))
	for rows.Next() {
		var name string
		var text bool
		if err := rows.Scan(&name, &text); err != nil {
			return unavailable
		}
		if _, ok := tableClasses[name]; !text || !ok || seen[name] {
			return mismatch
		}
		seen[name] = true
	}
	if rows.Err() != nil {
		return unavailable
	}
	if len(seen) != len(tableClasses) {
		return mismatch
	}

	return ctx.Err()
}

// An exact, case-sensitive inventory is required even for tables whose
// contents are checked separately. Batch the remaining counts and emptiness
// checks in the same snapshot. Only identifiers from the compiled plan enter
// SQL. The caller supplies the expected count and whether to check it here.
func splitProfileTables(ctx context.Context, tx *sql.Tx, count func(string) (int, bool)) bool {
	if checkSplitTableNames(ctx, tx) != nil {
		return false
	}
	var query strings.Builder
	var args []any
	query.WriteString("SELECT 1")
	for name := range tableClasses {
		if action, ok := SplitTablePlan(name); !ok || action == 0 {
			return false
		}
		n, check := count(name)
		if !check {
			continue
		}
		if n == 0 {
			query.WriteString(` AND NOT EXISTS(SELECT 1 FROM main."` + name + `")`)
		} else {
			query.WriteString(` AND (SELECT count(*) FROM main."` + name + `")=?`)
			args = append(args, n)
		}
	}
	return inactiveCheck(ctx, tx, query.String(), args...)
}

func inactiveCheck(ctx context.Context, tx *sql.Tx, query string, args ...any) bool {
	var ok bool
	return tx.QueryRowContext(ctx, query, args...).Scan(&ok) == nil && ok
}
