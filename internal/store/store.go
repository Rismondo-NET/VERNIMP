// Package store is the SQLite persistence layer: connection setup, forward-only
// migrations, transactions and the domain repositories.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"modernc.org/sqlite" // pure-Go SQLite driver (no cgo)
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("store: not found")

// ErrConflict is returned on a uniqueness violation.
var ErrConflict = errors.New("store: conflict")

// DB wraps the SQLite handle.
type DB struct {
	sql     *sql.DB
	path    string
	guarded bool
	// live is the commit guard of a database opened by OpenGuardedExisting.
	live *liveConnector
	// afterCommit, when set, runs after every transaction that committed.
	afterCommit func(context.Context)
	// follow runs after afterCommit.
	follow func(context.Context)
	// A dedicated offline writer cannot retry compaction, even on error.
	compactStarted atomic.Bool
	serves         atomic.Int32 // see writer_order.go
}

// AfterCommit sets a function that runs after each committed transaction. It is
// set once, before the database is used by more than one goroutine, and must be
// quick and safe to call from any of them.
func (d *DB) AfterCommit(f func(context.Context)) { d.afterCommit = f }

// Follow sets a second such function, for what other databases copy from a
// committed transaction. The same rules apply.
func (d *DB) Follow(f func(context.Context)) { d.follow = f }

// Querier is implemented by *sql.DB and *sql.Tx.
type Querier interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

// Open opens (creating if needed) the database at path in WAL mode and applies
// pending migrations. It never rewrites an applied migration.
func Open(ctx context.Context, path string) (*DB, error) { return openMigrated(ctx, path, "rwc") }

// OpenUpgrading is Open for a database that must be there. SQLite itself never
// creates the file. A link, and a file without the schema of VERNIMP, are
// refused before anything is written to them.
func OpenUpgrading(ctx context.Context, path string) (*DB, error) {
	if st, err := os.Lstat(path); err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() {
		return nil, errNotOurs
	}
	return openMigrated(ctx, path, "rw")
}

var errNotOurs = errors.New("store: this file is not a database of VERNIMP")

func openMigrated(ctx context.Context, path, mode string) (*DB, error) {
	q := url.Values{"mode": {mode}}
	q.Add("_pragma", "busy_timeout("+busyWait+")")
	if mode == "rwc" {
		q.Add("_pragma", "journal_mode(WAL)")
	}
	// Set on every writer in the pool, not just the connection that opens it.
	q.Add("_pragma", "secure_delete(1)")
	// FULL, not NORMAL: an intent record must survive power loss before the side
	// effect it describes is performed.
	q.Add("_pragma", "synchronous(FULL)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Set("_txlock", "immediate")
	db, err := openSQLite(ctx, path, q)
	if err != nil {
		return nil, err
	}
	if mode == "rw" {
		var steps int
		if err := db.sql.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&steps); err != nil || steps == 0 {
			return nil, errors.Join(errNotOurs, err, db.Close())
		}
		// The file remembers this mode, so it holds for every connection.
		var journal string
		if err := db.sql.QueryRowContext(ctx, `PRAGMA journal_mode(WAL)`).Scan(&journal); err != nil || journal != "wal" {
			return nil, errors.Join(fmt.Errorf("store: the write-ahead log is not available, journal mode %q", journal), err, db.Close())
		}
	}
	if err := db.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// OpenExisting opens a database without creating it or applying migrations.
func OpenExisting(ctx context.Context, path string) (*DB, error) {
	return openSQLite(ctx, path, existingOptions())
}

func existingOptions() url.Values {
	return url.Values{
		"mode": {"rw"}, "_txlock": {"immediate"},
		"_pragma": {"busy_timeout(10000)", "synchronous(FULL)", "foreign_keys(1)", "trusted_schema(0)", "secure_delete(1)"},
	}
}

// OpenReadOnly opens an existing live database without changing the main file
// or installing migrations. Unlike OpenSnapshot, it reads committed WAL data.
func OpenReadOnly(ctx context.Context, path string) (*DB, error) {
	return openSQLite(ctx, path, url.Values{"mode": {"ro"}, "_pragma": {"busy_timeout(10000)", "trusted_schema(0)", "query_only(1)"}})
}

// OpenSnapshot opens a standalone, immutable database without writable sidecars.
// It must not be used for a live database or one that needs its WAL.
func OpenSnapshot(ctx context.Context, path string) (*DB, error) {
	return openSQLite(ctx, path, url.Values{"mode": {"ro"}, "immutable": {"1"}, "_pragma": {"trusted_schema(0)", "query_only(1)"}})
}

func sqliteDSN(path string, q url.Values) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return "file:" + (&url.URL{Path: filepath.ToSlash(absolute)}).EscapedPath() + "?" + q.Encode(), nil
}

func openSQLite(ctx context.Context, path string, q url.Values) (*DB, error) {
	dsn, err := sqliteDSN(path, q)
	if err != nil {
		return nil, err
	}
	c, err := sqlite.NewConnector(dsn)
	if err != nil {
		return nil, err
	}
	return openPool(ctx, path, sql.OpenDB(keptConnector{c}))
}

func openPool(ctx context.Context, path string, h *sql.DB) (*DB, error) {
	h.SetMaxOpenConns(4)
	if err := h.PingContext(ctx); err != nil {
		_ = h.Close()
		return nil, err
	}
	return &DB{sql: h, path: path}, nil
}

// Close closes the database.
func (d *DB) Close() error { return d.sql.Close() }

// SQL returns the underlying handle for packages that own their own tables.
func (d *DB) SQL() *sql.DB { return d.sql }

// Path returns the database file path.
func (d *DB) Path() string { return d.path }

func (d *DB) migrate(ctx context.Context) error { return d.migrateThrough(ctx, 0, nil) }

// OpenMigrationReference builds an empty reference database from embedded
// migrations through version. When installed is supplied, it contains the
// recorded version/name pairs, so omitted migrations can be gaps from a build
// that did not yet include them. The caller must close the result.
func OpenMigrationReference(ctx context.Context, version int, installed map[int]string) (*DB, error) {
	if version < 1 {
		return nil, errors.New("store: a schema version is required")
	}
	h, err := sql.Open("sqlite", "file::memory:?_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	h.SetMaxOpenConns(1)
	db := &DB{sql: h}
	if err := db.migrateThrough(ctx, version, installed); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func (d *DB) migrateThrough(ctx context.Context, through int, installed map[int]string) error {
	if _, err := d.sql.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_ms INTEGER NOT NULL)`); err != nil {
		return err
	}
	migrations, err := migrationList()
	if err != nil {
		return err
	}
	// Forward-only: refuse a schema the binary does not know. Package-assigned
	// migration numbers may have gaps (including gaps filled by later merges).
	latest := migrations[len(migrations)-1].version
	applied, err := installedVersions(ctx, d.sql, latest)
	if err != nil {
		return err
	}
	matched := 0
	for _, m := range migrations {
		if through != 0 && m.version > through {
			break
		}
		if installed != nil {
			if name, ok := installed[m.version]; !ok {
				continue
			} else if name != m.name {
				return errors.New("store: the recorded migration name does not match the embedded migration")
			}
			matched++
		}
		if applied[m.version] {
			continue
		}
		// Another opener may have installed a missing version since our read.
		// Recheck under the same write lock that protects the migration.
		if err := d.Tx(ctx, func(tx *sql.Tx) error {
			var have int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version=?`, m.version).Scan(&have); err != nil || have > 0 {
				return err
			}
			body, err := migrationFS.ReadFile("migrations/" + m.name)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				return fmt.Errorf("migration %s: %w", m.name, err)
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO schema_migrations(version,name,applied_ms) VALUES(?,?,0)`, m.version, m.name)
			return err
		}); err != nil {
			return err
		}
	}
	if matched != len(installed) {
		return errors.New("store: the recorded migration is not embedded in this binary")
	}
	return nil
}

// Read the append-only migration history once. A maximum alone cannot tell
// whether a later release has filled a gap in an earlier release's numbering.
func installedVersions(ctx context.Context, db *sql.DB, latest int) (map[int]bool, error) {
	rows, err := db.QueryContext(ctx, "SELECT version FROM schema_migrations ORDER BY version DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	versions := make(map[int]bool)
	for rows.Next() {
		var raw any
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		version, ok := raw.(int64)
		if !ok {
			return nil, errors.New("store: expected an integer schema version")
		}
		if version > int64(latest) {
			return nil, fmt.Errorf("store: database schema %d is newer than this release (%d)", version, latest)
		}
		if version > 0 {
			versions[int(version)] = true
		}
	}
	return versions, rows.Err()
}

// SchemaVersion reads the highest migration installed in a database.
func SchemaVersion(ctx context.Context, q Querier) (int, error) {
	var version int
	err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&version)
	return version, err
}

type migration struct {
	name    string
	version int
}

// LatestSchemaVersion is the highest migration this binary can apply.
func LatestSchemaVersion() (int, error) {
	m, err := migrationList()
	if err != nil {
		return 0, err
	}
	return m[len(m)-1].version, nil
}

func migrationList() ([]migration, error) {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, err
	}
	var migrations []migration
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		version, err := strconv.Atoi(strings.SplitN(e.Name(), "_", 2)[0])
		if err != nil || version < 1 {
			return nil, fmt.Errorf("store: bad migration name %q", e.Name())
		}
		migrations = append(migrations, migration{e.Name(), version})
	}
	sort.Slice(migrations, func(i, j int) bool { return migrations[i].version < migrations[j].version })
	if len(migrations) == 0 {
		return nil, errors.New("store: no embedded migrations")
	}
	for i := 1; i < len(migrations); i++ {
		if migrations[i-1].version == migrations[i].version {
			return nil, fmt.Errorf("store: duplicate migration number %d", migrations[i].version)
		}
	}
	return migrations, nil
}

// Tx runs fn in an immediate transaction. With a recovery image retained,
// end empty maintenance passes by rollback. SQLite invokes the commit hook
// even for BEGIN IMMEDIATE with no changes. Never bypass it on a commit.
func (d *DB) Tx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	defer d.orderWriter()()
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	return d.finishTx(ctx, tx, fn)
}

// ErrBusy: another writer held the database for longer than TxSoon waits.
var ErrBusy = errors.New("store: another operation holds the database")

// The two waits for the write lock, in milliseconds. A connection of a guarded
// database may be set to these and nothing else (see authorizeLive).
const (
	busyWait = "10000"
	soonWait = "100"
)

// Read runs fn on one snapshot. It never waits for a writer and holds up none.
func (d *DB) Read(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := d.sql.BeginTx(ctx, &sql.TxOptions{ReadOnly: true}) // plain BEGIN
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return fn(tx)
}

// TxSoon is Tx for work that is tried again later: it gives up with ErrBusy
// after a tenth of a second instead of ten seconds. Use it where a person or a
// shared worker waits for a tenant's database that something else may hold.
func (d *DB) TxSoon(ctx context.Context, fn func(tx *sql.Tx) error) (err error) {
	defer d.orderWriter()()
	conn, err := d.sql.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout="+soonWait); err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	// The connection goes back to the pool with the ordinary wait or not at all.
	if _, reset := conn.ExecContext(context.WithoutCancel(ctx), "PRAGMA busy_timeout="+busyWait); reset != nil {
		if err == nil {
			_ = tx.Rollback()
		}
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		return errors.Join(err, reset)
	}
	if err != nil {
		var fault *sqlite.Error
		if errors.As(err, &fault) && fault.Code()&0xff == 5 { // SQLITE_BUSY
			return errors.Join(ErrBusy, err)
		}
		return err
	}
	return d.finishTx(ctx, tx, fn)
}

func (d *DB) finishTx(ctx context.Context, tx *sql.Tx, fn func(tx *sql.Tx) error) error {
	// Also after a panic in fn, which somebody above may recover from. After a
	// commit this does nothing.
	defer func() { _ = tx.Rollback() }()
	var before tenantChanges
	track := d.live != nil && ctx.Value(maintenanceDB{}) == d && d.live.hasImage() && before.read(ctx, tx)
	if err := fn(tx); err != nil {
		return err
	}
	if track {
		var after tenantChanges
		if after.read(ctx, tx) && before == after {
			if err := tx.Rollback(); err != nil {
				return err
			}
			return ctx.Err()
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if d.afterCommit != nil {
		d.afterCommit(ctx)
	}
	if d.follow != nil {
		d.follow(ctx)
	}
	return nil
}

// Ms converts a time to the integer stored in the database.
func Ms(t time.Time) int64 { return t.UnixMilli() }

// T converts a stored integer back to a UTC time.
func T(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

// NullMs converts an optional time.
func NullMs(t time.Time) sql.NullInt64 {
	if t.IsZero() {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: Ms(t), Valid: true}
}

// FromNullMs converts an optional stored time.
func FromNullMs(n sql.NullInt64) time.Time {
	if !n.Valid {
		return time.Time{}
	}
	return T(n.Int64)
}

// NewID returns prefix_<24 hex chars>.
func NewID(prefix string) string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("store: no randomness: " + err.Error())
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}

// IsUnique reports whether err is a uniqueness violation.
func IsUnique(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "UNIQUE constraint failed") || strings.Contains(s, "constraint failed: UNIQUE")
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
