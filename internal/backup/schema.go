package backup

import (
	"context"
	"database/sql"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type schemaObject struct {
	kind, name, table string
	definition        sql.NullString
}

func schemaObjects(ctx context.Context, q store.Querier) ([]schemaObject, error) {
	rows, err := q.QueryContext(ctx, `SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var objects []schemaObject
	for rows.Next() {
		var o schemaObject
		if err := rows.Scan(&o.kind, &o.name, &o.table, &o.definition); err != nil {
			return nil, err
		}
		objects = append(objects, o)
	}
	return objects, rows.Err()
}

func verifySchema(ctx context.Context, snapshot store.Querier, version int, authenticated bool) error {
	rows, err := snapshot.QueryContext(ctx, `SELECT version,name FROM schema_migrations ORDER BY version`)
	if err != nil {
		return wrap("backup_schema_invalid", "the snapshot migration history is unreadable", err)
	}
	installed := map[int]string{}
	for rows.Next() {
		var n int
		var name string
		if err := rows.Scan(&n, &name); err != nil {
			_ = rows.Close()
			return wrap("backup_schema_invalid", "the snapshot migration history is unreadable", err)
		}
		installed[n] = name
	}
	if err := rows.Close(); err != nil {
		return wrap("backup_schema_invalid", "the snapshot migration history is unreadable", err)
	}
	if err := rows.Err(); err != nil {
		return wrap("backup_schema_invalid", "the snapshot migration history is unreadable", err)
	}
	// A legacy archive must not be able to drop schema objects by claiming a
	// gap. Authenticated snapshots may preserve a real package-number gap.
	var selection map[int]string
	if authenticated {
		selection = installed
	}
	ref, err := store.OpenMigrationReference(ctx, version, selection)
	if err != nil {
		return wrap("backup_schema_invalid", "the snapshot migration history does not match this release", err)
	}
	defer ref.Close()
	if !authenticated {
		refRows, err := ref.SQL().QueryContext(ctx, `SELECT version,name FROM schema_migrations`)
		if err != nil {
			return err
		}
		defer refRows.Close()
		for refRows.Next() {
			var n int
			var name string
			if err := refRows.Scan(&n, &name); err != nil {
				return err
			}
			if installed[n] != name {
				return wrap("backup_schema_invalid", "the legacy snapshot is missing a migration recorded by this release", nil)
			}
			delete(installed, n)
		}
		if err := refRows.Err(); err != nil {
			return err
		}
		if len(installed) != 0 {
			return wrap("backup_schema_invalid", "the legacy snapshot includes an unknown migration", nil)
		}
	}
	expected, err := schemaObjects(ctx, ref.SQL())
	if err != nil {
		return err
	}
	actual, err := schemaObjects(ctx, snapshot)
	if err != nil || !slices.Equal(expected, actual) {
		return wrap("backup_schema_invalid", "the snapshot schema objects do not match the embedded migrations for its schema version", err)
	}
	return nil
}
