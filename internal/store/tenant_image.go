package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/url"
	"os"
	"path/filepath"

	"modernc.org/sqlite"
)

// Tenant image recovery keeps one exact serialized image of a guarded
// database in process memory and can write it back once. The image never
// leaves this package; callers only see its SHA-256 digest.
//
// Any commit attempt on the guarded pool, vetoed or not, discards the image
// before SQLite commits, so a restore can only undo changes made outside this
// process's guarded pool. The caller enforces tenant identity, generation,
// quarantine, point approval, checkpoints, idle handoff, integrity and
// authorization before CaptureTenantImage and after RestoreTenantImage, and
// keeps admission drained while either runs.

func (c *liveConnector) dropImageLocked() {
	clear(c.image)
	c.image = nil
	c.imageSum = [32]byte{}
}

func (c *liveConnector) hasImage() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.image != nil
}

type maintenanceDB struct{}

// MaintenanceContext marks background passes that only change rows in d.
// No schema or connection settings may be written by these passes.
func (d *DB) MaintenanceContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, maintenanceDB{}, d)
}

// DiscardTenantImage wipes a point whose journal or anchor could not be confirmed.
func (d *DB) DiscardTenantImage() {
	if d.live != nil {
		d.live.invalidateImage()
	}
}

// Use connection-local counters only inside the same immediate transaction.
// Also account for DDL and AUTOINCREMENT progress from ignored inserts.
// If inspection fails, ordinary commit and invalidation still apply.
type tenantChanges struct {
	rows, schema int64
	sequences    string
}

func (v *tenantChanges) read(ctx context.Context, tx *sql.Tx) bool {
	return tx.QueryRowContext(ctx, `SELECT total_changes(),(SELECT schema_version FROM pragma_schema_version),
 (SELECT json_group_array(json_array(name,seq) ORDER BY rowid) FROM main.sqlite_sequence)`).Scan(&v.rows, &v.schema, &v.sequences) == nil
}

func (c *liveConnector) invalidateImage() {
	c.mu.Lock()
	c.dropImageLocked()
	c.mu.Unlock()
}

// guardedConn returns the guarded driver connection behind raw.
func guardedConn(raw any, owner *liveConnector) (*liveConn, bool) {
	c, ok := raw.(*liveConn)
	return c, ok && c.owner == owner && owner != nil
}

// frozenImage serializes the committed main image on conn, which must hold
// BEGIN IMMEDIATE. The returned slice is private to the caller.
func frozenImage(ctx context.Context, conn *sql.Conn, owner *liveConnector) ([]byte, error) {
	var pages, size int64
	if conn.QueryRowContext(ctx, "PRAGMA main.page_size").Scan(&size) != nil ||
		conn.QueryRowContext(ctx, "PRAGMA main.page_count").Scan(&pages) != nil ||
		!fitsFrozenImage(pages, size) || ctx.Err() != nil {
		return nil, ErrConflict
	}
	var image []byte
	err := conn.Raw(func(raw any) error {
		c, ok := guardedConn(raw, owner)
		if !ok {
			return ErrConflict
		}
		s, ok := c.liveDriverConn.(interface{ Serialize() ([]byte, error) })
		if !ok {
			return ErrConflict
		}
		v, err := s.Serialize()
		if err != nil || int64(len(v)) != pages*size {
			clear(v)
			return ErrConflict
		}
		image = v
		return nil
	})
	if err != nil {
		return nil, ErrConflict
	}
	return image, nil
}

// withImmediate runs f on one pooled connection inside BEGIN IMMEDIATE and
// always rolls back. A connection that may still hold a transaction is
// discarded rather than returned to the pool.
func (d *DB) withImmediate(ctx context.Context, f func(*sql.Conn) error) (err error) {
	conn, err := d.sql.Conn(ctx)
	if err != nil {
		return ErrConflict
	}
	defer func() {
		if conn.Close() != nil {
			err = ErrConflict
		}
	}()
	if _, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		return ErrConflict
	}
	defer func() { // also after a panic in f
		if _, rollback := conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK"); rollback != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			err = ErrConflict
		}
	}()
	return f(conn)
}

func (d *DB) imageReady(ctx context.Context) bool {
	return d != nil && d.guarded && d.live != nil && d.sql != nil && ctx != nil && ctx.Err() == nil
}

// CaptureTenantImage replaces the retained image with the current committed
// main image (including WAL pages) and returns its digest. It holds the
// writer lock throughout, so no commit can interleave.
func (d *DB) CaptureTenantImage(ctx context.Context) ([32]byte, error) {
	if !d.imageReady(ctx) {
		return [32]byte{}, ErrConflict
	}
	owner := d.live
	owner.invalidateImage()
	var sum [32]byte
	err := d.withImmediate(ctx, func(conn *sql.Conn) error {
		role, err := GetDatabaseRole(ctx, conn)
		if err != nil || role.Role != "tenant" || role.Preparing || role.TenantID == "" || role.PlatformInstanceID == "" {
			return ErrConflict
		}
		image, err := frozenImage(ctx, conn, owner)
		if err != nil {
			return err
		}
		sum = sha256.Sum256(image)
		owner.mu.Lock()
		defer owner.mu.Unlock()
		// Store before ROLLBACK releases the writer lock: any later commit
		// hook then finds and drops this image.
		if owner.imageDone || owner.restoring.Load() || ctx.Err() != nil {
			clear(image)
			return ErrConflict
		}
		owner.dropImageLocked()
		owner.image, owner.imageSum = image, sum
		return nil
	})
	if err != nil {
		owner.invalidateImage()
		return [32]byte{}, ErrConflict
	}
	return sum, nil
}

// HasTenantImage reports whether the retained image has this digest and is
// still current for this process's guarded pool.
func (d *DB) HasTenantImage(digest [32]byte) bool {
	if d == nil || !d.guarded || d.live == nil || digest == ([32]byte{}) {
		return false
	}
	d.live.mu.Lock()
	defer d.live.mu.Unlock()
	return d.live.image != nil && subtle.ConstantTimeCompare(d.live.imageSum[:], digest[:]) == 1
}

// takeImage removes the retained image if it has digest.
func (c *liveConnector) takeImage(digest [32]byte) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.imageDone || c.image == nil || digest == ([32]byte{}) ||
		subtle.ConstantTimeCompare(c.imageSum[:], digest[:]) != 1 {
		return nil
	}
	image := c.image
	c.image, c.imageSum = nil, [32]byte{}
	return image
}

// Header fields SQLite itself rewrites when it copies pages into a live file:
// file change counter, schema cookie (the backup bumps it), version-valid-for
// and the library version number.
func imageHeaderMasks() [4][2]int { return [4][2]int{{24, 28}, {40, 44}, {92, 96}, {96, 100}} }

// sameImage compares two serialized images, ignoring only the header fields
// SQLite maintains.
func sameImage(want, got []byte) bool {
	if len(want) != len(got) || len(want) < 100 {
		return false
	}
	start := 0
	for _, m := range imageHeaderMasks() {
		if !bytes.Equal(want[start:m[0]], got[start:m[0]]) {
			return false
		}
		start = m[1]
	}
	return bytes.Equal(want[start:], got[start:])
}

// RestoreTenantImage writes the retained image with digest back into the
// guarded database exactly once. The image is consumed whether or not the
// restore succeeds. The supervisor's commit veto is consulted (and its
// receipt consumed) before any change, because SQLite's backup path does not
// run the commit hook. Every other commit on the pool is vetoed meanwhile.
// Any error or ambiguity is ErrConflict; after an error the database may hold
// either image, so the caller must recheck before admitting traffic.
func (d *DB) RestoreTenantImage(ctx context.Context, digest [32]byte) (err error) {
	if !d.imageReady(ctx) || digest == ([32]byte{}) {
		return ErrConflict
	}
	owner := d.live
	if !owner.restoring.CompareAndSwap(false, true) {
		return ErrConflict
	}
	defer owner.restoring.Store(false)
	image := owner.takeImage(digest)
	if image == nil {
		return ErrConflict
	}
	defer clear(image)
	if sum := sha256.Sum256(image); subtle.ConstantTimeCompare(sum[:], digest[:]) != 1 {
		return ErrConflict
	}
	if ctx.Err() != nil || !owner.approveRestore() {
		return ErrConflict
	}
	src, cleanup, err := writeRestoreSource(filepath.Dir(d.Path()), image)
	if err != nil {
		return ErrConflict
	}
	defer func() {
		if cleanup() != nil {
			err = ErrConflict
		}
	}()
	if err := d.restorePages(ctx, owner, src); err != nil {
		return ErrConflict
	}
	return d.withImmediate(context.WithoutCancel(ctx), func(conn *sql.Conn) error {
		got, err := frozenImage(context.WithoutCancel(ctx), conn, owner)
		defer clear(got)
		if err != nil || !sameImage(image, got) {
			return ErrConflict
		}
		return nil
	})
}

// restorePages copies src over the main database of one guarded connection.
func (d *DB) restorePages(ctx context.Context, owner *liveConnector, src string) error {
	conn, err := d.sql.Conn(ctx)
	if err != nil {
		return ErrConflict
	}
	if ctx.Err() != nil {
		return errors.Join(ErrConflict, conn.Close())
	}
	err = conn.Raw(func(raw any) error {
		c, ok := guardedConn(raw, owner)
		if !ok {
			return ErrConflict
		}
		r, ok := c.liveDriverConn.(interface {
			NewRestore(string) (*sqlite.Backup, error)
		})
		if !ok {
			return ErrConflict
		}
		b, err := r.NewRestore(src)
		if err != nil {
			return ErrConflict
		}
		more, step := b.Step(-1)
		if finish := b.Finish(); step != nil || finish != nil || more {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		// The connection may be in an unknown state; never pool it again.
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}
	return errors.Join(err, conn.Close())
}

// approveRestore asks the supervisor exactly as a commit would. A panic or
// refusal vetoes.
func (c *liveConnector) approveRestore() (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return c.beforeCommit()
}

// writeRestoreSource writes image to a new private file and returns an
// immutable read-only SQLite URI for it, plus its cleanup.
func writeRestoreSource(parent string, image []byte) (string, func() error, error) {
	dir, err := os.MkdirTemp(parent, "vernimp-image-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() error { return os.RemoveAll(dir) }
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", nil, errors.Join(err, cleanup())
	}
	path := filepath.Join(dir, "image.db")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", nil, errors.Join(err, cleanup())
	}
	_, werr := f.Write(image)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		return "", nil, errors.Join(err, cleanup())
	}
	src, err := sqliteDSN(path, url.Values{"mode": {"ro"}, "immutable": {"1"}})
	if err != nil {
		return "", nil, errors.Join(err, cleanup())
	}
	return src, cleanup, nil
}
