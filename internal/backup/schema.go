package backup

import (
	"context"
	"database/sql"
	"maps"
	"slices"
	"sync/atomic"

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

// VerifyCurrentSchema checks an installation against the complete embedded
// migration history and its schema objects, without migrating the source.
func VerifyCurrentSchema(ctx context.Context, q store.Querier) error {
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		return err
	}
	return verifySchema(ctx, q, latest, false)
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
	expected, err := references.expected(ctx, version, installed, authenticated)
	if err != nil {
		return err
	}
	actual, err := schemaObjects(ctx, snapshot)
	if err != nil || !slices.Equal(expected, actual) {
		return wrap("backup_schema_invalid", "the snapshot schema objects do not match the embedded migrations for its schema version", err)
	}
	return nil
}

// Keep the most recent embedded reference per history policy, never a snapshot
// or verification result. Immutable entries allow independent concurrent misses.
type schemaReference struct {
	version int
	history map[int]string
	objects []schemaObject
}

type schemaCache struct {
	complete      atomic.Pointer[schemaReference]
	authenticated atomic.Pointer[schemaReference]
}

var references schemaCache

func (c *schemaCache) expected(ctx context.Context, version int, installed map[int]string, authenticated bool) ([]schemaObject, error) {
	// A legacy archive must not be able to drop schema objects by claiming a
	// gap. Authenticated snapshots may preserve a real package-number gap.
	var selection map[int]string
	slot := &c.complete
	if authenticated {
		slot = &c.authenticated
		selection = installed
	}
	if prior := slot.Load(); prior != nil && prior.version == version && maps.Equal(prior.history, installed) {
		return prior.objects, nil
	}
	ref, err := store.OpenMigrationReference(ctx, version, selection)
	if err != nil {
		return nil, wrap("backup_schema_invalid", "the snapshot migration history does not match this release", err)
	}
	defer ref.Close()
	if !authenticated {
		refRows, err := ref.SQL().QueryContext(ctx, `SELECT version,name FROM schema_migrations`)
		if err != nil {
			return nil, err
		}
		defer refRows.Close()
		remaining := len(installed)
		for refRows.Next() {
			var n int
			var name string
			if err := refRows.Scan(&n, &name); err != nil {
				return nil, err
			}
			if installed[n] != name {
				return nil, wrap("backup_schema_invalid", "the legacy snapshot is missing a migration recorded by this release", nil)
			}
			remaining--
		}
		if err := refRows.Err(); err != nil {
			return nil, err
		}
		if remaining != 0 {
			return nil, wrap("backup_schema_invalid", "the legacy snapshot includes an unknown migration", nil)
		}
	}
	expected, err := schemaObjects(ctx, ref.SQL())
	if err != nil {
		return nil, err
	}
	slot.Store(&schemaReference{version: version, history: maps.Clone(installed), objects: expected})
	return expected, nil
}
