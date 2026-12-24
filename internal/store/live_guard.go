package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	"modernc.org/sqlite"
)

// OpenGuardedExisting applies the live supervisor's commit veto to every
// physical connection, including replacement connections. The caller must
// own the database exclusively. Other pools and filesystem writes are outside
// this guard. beforeCommit must be concurrency-safe, fail closed and never
// reenter SQLite. Even a read in BEGIN IMMEDIATE can invoke it at commit.
func OpenGuardedExisting(ctx context.Context, path string, beforeCommit func() bool) (*DB, error) {
	if ctx == nil || ctx.Err() != nil || path == "" || beforeCommit == nil {
		return nil, ErrConflict
	}
	dsn, err := sqliteDSN(path, existingOptions())
	if err != nil {
		return nil, err
	}
	c := &liveConnector{dsn: dsn, beforeCommit: beforeCommit}
	db, err := openPool(ctx, path, sql.OpenDB(c))
	if err != nil {
		return nil, err
	}
	db.guarded = true
	db.live = c
	return db, nil
}

type liveConnector struct {
	d            sqlite.Driver
	dsn          string
	beforeCommit func() bool
	// restoring vetoes every commit while a tenant image is written back.
	restoring atomic.Bool
	// mu guards the one retained tenant image; see tenant_image.go.
	mu        sync.Mutex
	image     []byte
	imageSum  [32]byte
	imageDone bool // set by Close; no image is retained afterwards
}

// Close is called by sql.DB.Close and drops the retained image.
func (c *liveConnector) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropImageLocked()
	c.imageDone = true
	return nil
}

func (c *liveConnector) Driver() driver.Driver { return c }

func (c *liveConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.Open(c.dsn)
}

// Keep hook replacement, backup destinations and Deserialize out of Conn.Raw.
// Preserve the driver's context handling and pool validation.
type liveDriverConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.Pinger
	driver.SessionResetter
	driver.Validator
}

type liveConn struct {
	*keptConn
	owner   *liveConnector
	refused atomic.Bool
}

// An outer SAVEPOINT can leave its writer transaction open after a veto.
// Never hand that session to another caller, or permit a later commit on it.
func (c *liveConn) IsValid() bool {
	return !c.refused.Load() && c.liveDriverConn.IsValid()
}

func (c *liveConnector) Open(name string) (driver.Conn, error) {
	if name != c.dsn {
		return nil, ErrConflict
	}
	raw, err := c.d.Open(name)
	if err != nil {
		return nil, err
	}
	conn, ok := raw.(interface {
		liveDriverConn
		sqlite.HookRegisterer
		sqlite.AuthorizerRegisterer
	})
	if !ok || conn.RegisterAuthorizer(authorizeLive) != nil {
		return nil, errors.Join(ErrConflict, raw.Close())
	}
	live := &liveConn{keptConn: keepStatements(conn), owner: c}
	conn.RegisterCommitHook(func() (result int32) {
		result = 1
		defer func() {
			_ = recover() // A failed guard must veto the commit.
			if result != 0 {
				live.refused.Store(true)
			}
		}()
		// Any commit attempt, vetoed or not, makes a retained image stale.
		c.invalidateImage()
		if !live.refused.Load() && !c.restoring.Load() && c.beforeCommit() {
			return 0
		}
		return result
	})
	return live, nil
}

// VACUUM replaces the database through the backup API without a commit
// callback. SQLite authorizes its internal ATTACH, including for VACUUM INTO.
// Live writers do not manage database files or change connection policy.
func authorizeLive(action sqlite.AuthorizerActionCode, name, arg, _, _ string) sqlite.AuthorizerReturnCode {
	switch action {
	case sqlite.AuthAttach, sqlite.AuthDetach:
		return sqlite.AuthorizerDeny
	case sqlite.AuthPragma:
		switch strings.ToLower(name) {
		case "wal_checkpoint", "integrity_check", "quick_check", "foreign_key_check",
			"table_info", "table_xinfo", "index_info", "index_xinfo", "index_list", "foreign_key_list":
			return sqlite.AuthorizerOK
		case "page_size", "page_count", "freelist_count", "database_list", "schema_version",
			"journal_mode", "secure_delete", "synchronous", "busy_timeout", "query_only", "trusted_schema",
			"foreign_keys", "ignore_check_constraints", "defer_foreign_keys", "read_uncommitted", "writable_schema":
			// TxSoon shortens the wait for the lock and puts it back.
			if arg == "" || strings.EqualFold(name, "busy_timeout") && (arg == busyWait || arg == soonWait) {
				return sqlite.AuthorizerOK
			}
		}
		return sqlite.AuthorizerDeny
	}
	return sqlite.AuthorizerOK
}

// Bounds only the tenant image kept in process memory (tenant_image.go).
// Digests of a live database read page by page and have no size limit.
const maxFrozenBytes = 64 << 20

// Check the limit before multiplying or asking the driver to allocate.
func fitsFrozenImage(pages, size int64) bool {
	return size > 0 && pages > 0 && pages <= maxFrozenBytes/size
}

// WithFrozenImage holds the writer lock through visit. Only the digest of
// SQLite's committed main image (including WAL pages) leaves this package.
// The pages are read from one snapshot before the writer lock is taken, so a
// large database does not block its writers for the length of the read. The
// lock is refused when anything was committed after that snapshot.
// Callers must still check integrity and bind the actual files independently.
// The visitor must not attempt to write this database.
func (d *DB) WithFrozenImage(ctx context.Context, visit func([32]byte) error) (err error) {
	if d == nil || !d.guarded || visit == nil {
		return ErrConflict
	}
	return d.readImage(ctx, func(conn *sql.Conn, digest [32]byte) error {
		// Even without a matching row this takes the write reservation. SQLite
		// refuses it (SQLITE_BUSY_SNAPSHOT) when the snapshot is outdated.
		if _, err := conn.ExecContext(ctx, "DELETE FROM main.sqlite_sequence WHERE 0"); err != nil {
			return errors.Join(ErrConflict, err)
		}
		return errors.Join(visit(digest), ctx.Err())
	})
}

// CommittedDigest is the digest of the committed main image, including WAL
// pages. It changes neither the database nor its WAL, so files left by a crash
// can be compared before anything replays them.
func (d *DB) CommittedDigest(ctx context.Context) (digest [32]byte, err error) {
	if d == nil {
		return digest, ErrConflict
	}
	err = d.readImage(ctx, func(_ *sql.Conn, sum [32]byte) error {
		digest = sum
		return nil
	})
	if err != nil {
		return [32]byte{}, err
	}
	return digest, nil
}

func (d *DB) readImage(ctx context.Context, use func(*sql.Conn, [32]byte) error) (err error) {
	if d.sql == nil || ctx == nil || ctx.Err() != nil {
		return ErrConflict
	}
	conn, err := d.sql.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, conn.Close()) }()
	if _, err = conn.ExecContext(ctx, "BEGIN DEFERRED"); err != nil {
		// Cancellation can race acquisition. Never lend a possible open
		// transaction to the next borrower.
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		return err
	}
	defer func() {
		if _, rollback := conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK"); rollback != nil {
			// A possibly locked connection must never return to the pool.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			err = errors.Join(err, rollback)
		}
	}()
	digest, err := hashFrozenPages(ctx, conn)
	if err != nil || ctx.Err() != nil {
		return ErrConflict
	}
	return use(conn, digest)
}

// hashFrozenPages digests the committed main image one page at a time, so
// memory use does not grow with the database. conn must hold a transaction.
// The result equals the file's own digest after a TRUNCATE checkpoint.
func hashFrozenPages(ctx context.Context, conn *sql.Conn) (digest [32]byte, err error) {
	var pages, size, next int64
	if conn.QueryRowContext(ctx, "PRAGMA main.page_size").Scan(&size) != nil ||
		conn.QueryRowContext(ctx, "PRAGMA main.page_count").Scan(&pages) != nil || size < 512 || pages < 1 {
		return digest, ErrConflict
	}
	rows, err := conn.QueryContext(ctx, "SELECT pgno,data FROM sqlite_dbpage('main') ORDER BY pgno")
	if err != nil {
		return digest, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	sum := sha256.New()
	for rows.Next() {
		var number int64
		var page sql.RawBytes
		if err := rows.Scan(&number, &page); err != nil {
			return digest, err
		}
		if next++; number != next || int64(len(page)) != size {
			return digest, ErrConflict
		}
		sum.Write(page)
	}
	if err := rows.Err(); err != nil {
		return digest, err
	}
	if next != pages {
		return digest, ErrConflict
	}
	return [32]byte(sum.Sum(nil)), nil
}
