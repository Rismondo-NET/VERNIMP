package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/identitysource"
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
		if name == "platform_verified_groups" &&
			!inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.platform_verified_groups)`) && !inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.platform_verified_groups g
 WHERE NOT EXISTS(SELECT 1 FROM main.database_role WHERE role='combined' AND preparing=0) OR g.source<>'`+identitysource.Directory+`' OR NOT EXISTS(SELECT 1 FROM main.users u JOIN main.sign_in_settings s ON s.active=1 AND s.tenant_id=u.idp_tenant WHERE u.id=g.user_id AND u.idp_subject<>''))`) {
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
