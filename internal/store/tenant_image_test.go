package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
)

type imageFixture struct {
	db     *DB
	path   string
	calls  atomic.Int32
	refuse atomic.Bool
}

func newImageFixture(t *testing.T) *imageFixture {
	t.Helper()
	ctx := t.Context()
	f := &imageFixture{path: filepath.Join(t.TempDir(), "tenant.db")}
	base, err := Open(ctx, f.path)
	if err != nil {
		t.Fatal("fixture open failed")
	}
	if err := SetDatabaseRole(ctx, base.SQL(), DatabaseRole{Role: "combined"}, DatabaseRole{Role: "tenant", TenantID: "cell-001", PlatformInstanceID: NewID("inst")}); err != nil {
		t.Fatal(err)
	}
	_, err = base.SQL().ExecContext(ctx, `CREATE TABLE image_rows(id INTEGER PRIMARY KEY, note TEXT NOT NULL, pad BLOB)`)
	if err != nil || base.Close() != nil {
		t.Fatal("fixture schema failed")
	}
	f.db, err = OpenGuardedExisting(ctx, f.path, func() bool {
		f.calls.Add(1)
		return !f.refuse.Load()
	})
	if err != nil {
		t.Fatal("guarded open failed")
	}
	t.Cleanup(func() { _ = f.db.Close() })
	// Spread rows over many pages so the image is not just page one.
	for i := range 40 {
		if _, err := f.db.SQL().ExecContext(ctx, `INSERT INTO image_rows(note,pad) VALUES(?,zeroblob(3000))`, "kept-"+string(rune('a'+i%26))); err != nil {
			t.Fatal("guarded seed refused")
		}
	}
	return f
}

// outOfBand changes the file through an unguarded pool, as another owner
// would during a handoff. It never runs the guarded commit hook.
func (f *imageFixture) outOfBand(t *testing.T, stmt string) {
	t.Helper()
	other, err := OpenExisting(t.Context(), f.path)
	if err != nil {
		t.Fatal("unguarded open failed")
	}
	_, err = other.SQL().ExecContext(t.Context(), stmt)
	if err != nil || other.Close() != nil {
		t.Fatal("unguarded change failed")
	}
}

func (f *imageFixture) rows(t *testing.T) (n int, notes string) {
	t.Helper()
	err := f.db.SQL().QueryRowContext(t.Context(),
		`SELECT count(*), coalesce(group_concat(id||':'||note||':'||length(pad), ','),'') FROM (SELECT * FROM image_rows ORDER BY id)`).Scan(&n, &notes)
	if err != nil {
		t.Fatal("read failed")
	}
	return n, notes
}

func (f *imageFixture) image(t *testing.T) []byte {
	t.Helper()
	var got []byte
	err := f.db.withImmediate(t.Context(), func(conn *sql.Conn) error {
		v, err := frozenImage(t.Context(), conn, f.db.live)
		got = v
		return err
	})
	if err != nil {
		t.Fatal("image read failed")
	}
	return got
}

func TestTenantImageRestoreExact(t *testing.T) {
	ctx := t.Context()
	f := newImageFixture(t)
	wantN, wantNotes := f.rows(t)
	want := f.image(t)
	sum, err := f.db.CaptureTenantImage(ctx)
	if err != nil || !f.db.HasTenantImage(sum) {
		t.Fatal("capture failed")
	}
	calls := f.calls.Load()
	if f.db.HasTenantImage([32]byte{}) || f.db.HasTenantImage([32]byte{1}) {
		t.Fatal("unrelated digest accepted")
	}
	// Changes outside the guarded pool: delete, update, grow, new schema.
	f.outOfBand(t, `DELETE FROM image_rows WHERE id % 3 = 0`)
	f.outOfBand(t, `UPDATE image_rows SET note='changed' WHERE id = 1`)
	f.outOfBand(t, `CREATE TABLE stray(x); INSERT INTO image_rows(note,pad) SELECT 'stray', zeroblob(9000) FROM image_rows`)
	if n, notes := f.rows(t); n == wantN || notes == wantNotes || !f.db.HasTenantImage(sum) {
		t.Fatal("out-of-band change not visible or image dropped")
	}
	if err := f.db.RestoreTenantImage(ctx, sum); err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if f.calls.Load() != calls+1 {
		t.Fatal("restore did not consult the commit veto exactly once")
	}
	if n, notes := f.rows(t); n != wantN || notes != wantNotes {
		t.Fatal("restored rows differ")
	}
	if !sameImage(want, f.image(t)) {
		t.Fatal("restored image differs outside SQLite header fields")
	}
	var stray int
	if f.db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE name='stray'`).Scan(&stray) != nil || stray != 0 {
		t.Fatal("stray schema survived")
	}
	var ok string
	if f.db.SQL().QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&ok) != nil || ok != "ok" {
		t.Fatal("restored database not intact")
	}
	// One-shot: the image is gone, and the guard still governs commits.
	if f.db.HasTenantImage(sum) || !errors.Is(f.db.RestoreTenantImage(ctx, sum), ErrConflict) {
		t.Fatal("image restored twice")
	}
	f.refuse.Store(true)
	if _, err := f.db.SQL().ExecContext(ctx, `INSERT INTO image_rows(note) VALUES('vetoed')`); err == nil {
		t.Fatal("guard lost after restore")
	}
	f.refuse.Store(false)
	if _, err := f.db.SQL().ExecContext(ctx, `INSERT INTO image_rows(note) VALUES('after')`); err != nil {
		t.Fatal("guarded write after restore failed")
	}
	if n, _ := f.rows(t); n != wantN+1 {
		t.Fatal("write after restore lost")
	}
}

func TestTenantImageMaintenance(t *testing.T) {
	f := newImageFixture(t)
	ctx := f.db.MaintenanceContext(t.Context())
	run := func(stmt string) {
		t.Helper()
		if err := f.db.Tx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, stmt)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range []string{
		"DELETE FROM image_rows WHERE id=2",
		"CREATE TABLE sequence_probe(id INTEGER PRIMARY KEY AUTOINCREMENT, n INTEGER NOT NULL)",
		"INSERT OR IGNORE INTO sequence_probe(n) VALUES(NULL)",
	} {
		sum, err := f.db.CaptureTenantImage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		run("DELETE FROM image_rows WHERE id=-1")
		if !f.db.HasTenantImage(sum) {
			t.Fatal("empty maintenance expired the point")
		}
		run(stmt)
		if f.db.HasTenantImage(sum) {
			t.Fatal("maintenance committed without invalidating the point")
		}
	}
	var seq int
	if err := f.db.SQL().QueryRowContext(ctx, "SELECT seq FROM sqlite_sequence WHERE name='sequence_probe'").Scan(&seq); err != nil || seq != 1 {
		t.Fatal("lost sequence advance")
	}
}

func TestTenantImageStaleRefusals(t *testing.T) {
	ctx := t.Context()
	cases := map[string]func(t *testing.T, f *imageFixture){
		"discard": func(t *testing.T, f *imageFixture) { f.db.DiscardTenantImage() },
		"exec": func(t *testing.T, f *imageFixture) {
			_, _ = f.db.SQL().ExecContext(ctx, `INSERT INTO image_rows(note) VALUES('later')`)
		},
		"tx": func(t *testing.T, f *imageFixture) {
			tx, err := f.db.SQL().BeginTx(ctx, nil)
			if err != nil {
				t.Fatal("begin failed")
			}
			_, _ = tx.ExecContext(ctx, `UPDATE image_rows SET note='later' WHERE id=2`)
			_ = tx.Commit()
		},
		"read-only commit": func(t *testing.T, f *imageFixture) {
			tx, err := f.db.SQL().BeginTx(ctx, nil)
			if err != nil {
				t.Fatal("begin failed")
			}
			var n int
			_ = tx.QueryRowContext(ctx, `SELECT count(*) FROM image_rows`).Scan(&n)
			_ = tx.Commit()
		},
		"raw conn": func(t *testing.T, f *imageFixture) {
			conn, err := f.db.SQL().Conn(ctx)
			if err != nil {
				t.Fatal("conn failed")
			}
			_, _ = conn.ExecContext(ctx, `DELETE FROM image_rows WHERE id=3`)
			_ = conn.Close()
		},
		"vetoed": func(t *testing.T, f *imageFixture) {
			f.refuse.Store(true)
			defer f.refuse.Store(false)
			if _, err := f.db.SQL().ExecContext(ctx, `INSERT INTO image_rows(note) VALUES('vetoed')`); err == nil {
				t.Fatal("veto ignored")
			}
		},
		"replaced": func(t *testing.T, f *imageFixture) {
			f.outOfBand(t, `UPDATE image_rows SET note='other' WHERE id=4`)
			next, err := f.db.CaptureTenantImage(ctx)
			if err != nil || !f.db.HasTenantImage(next) {
				t.Fatal("second capture failed")
			}
		},
		"closed": func(t *testing.T, f *imageFixture) {
			if f.db.Close() != nil {
				t.Fatal("close failed")
			}
		},
	}
	for name, stale := range cases {
		t.Run(name, func(t *testing.T) {
			f := newImageFixture(t)
			sum, err := f.db.CaptureTenantImage(ctx)
			if err != nil {
				t.Fatal("capture failed")
			}
			stale(t, f)
			calls := f.calls.Load()
			if f.db.HasTenantImage(sum) || !errors.Is(f.db.RestoreTenantImage(ctx, sum), ErrConflict) {
				t.Fatal("stale image accepted")
			}
			if f.calls.Load() != calls {
				t.Fatal("stale restore consulted the commit veto")
			}
		})
	}
}

func TestTenantImageRefusals(t *testing.T) {
	ctx := t.Context()
	t.Run("veto keeps database", func(t *testing.T) {
		f := newImageFixture(t)
		sum, err := f.db.CaptureTenantImage(ctx)
		if err != nil {
			t.Fatal("capture failed")
		}
		f.outOfBand(t, `UPDATE image_rows SET note='handed-off' WHERE id=5`)
		before := f.image(t)
		f.refuse.Store(true)
		if !errors.Is(f.db.RestoreTenantImage(ctx, sum), ErrConflict) {
			t.Fatal("vetoed restore succeeded")
		}
		f.refuse.Store(false)
		if !sameImage(before, f.image(t)) || f.db.HasTenantImage(sum) {
			t.Fatal("vetoed restore changed database or kept image")
		}
	})
	t.Run("wrong digest keeps image", func(t *testing.T) {
		f := newImageFixture(t)
		sum, err := f.db.CaptureTenantImage(ctx)
		if err != nil {
			t.Fatal("capture failed")
		}
		other := sum
		other[0] ^= 1
		calls := f.calls.Load()
		if !errors.Is(f.db.RestoreTenantImage(ctx, other), ErrConflict) || !f.db.HasTenantImage(sum) || f.calls.Load() != calls {
			t.Fatal("wrong digest handled")
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if !errors.Is(f.db.RestoreTenantImage(cancelled, sum), ErrConflict) || !f.db.HasTenantImage(sum) {
			t.Fatal("cancelled restore consumed image")
		}
		if _, err := f.db.CaptureTenantImage(cancelled); !errors.Is(err, ErrConflict) {
			t.Fatal("cancelled capture accepted")
		}
	})
	t.Run("commits vetoed while restoring", func(t *testing.T) {
		f := newImageFixture(t)
		f.db.live.restoring.Store(true)
		calls := f.calls.Load()
		_, err := f.db.SQL().ExecContext(ctx, `INSERT INTO image_rows(note) VALUES('competing')`)
		f.db.live.restoring.Store(false)
		if err == nil || f.calls.Load() != calls {
			t.Fatal("competing commit not vetoed")
		}
		if _, err := f.db.CaptureTenantImage(ctx); err != nil {
			t.Fatal("capture after veto failed")
		}
	})
	t.Run("unguarded", func(t *testing.T) {
		plain, err := Open(ctx, filepath.Join(t.TempDir(), "plain.db"))
		if err != nil {
			t.Fatal("open failed")
		}
		defer plain.Close()
		if _, err := plain.CaptureTenantImage(ctx); !errors.Is(err, ErrConflict) ||
			plain.HasTenantImage([32]byte{1}) || !errors.Is(plain.RestoreTenantImage(ctx, [32]byte{1}), ErrConflict) {
			t.Fatal("unguarded database accepted")
		}
	})
}

func TestTenantImageHeaderMask(t *testing.T) {
	a := make([]byte, 4096)
	for i := range a {
		a[i] = byte(i)
	}
	for _, m := range imageHeaderMasks() {
		b := append([]byte(nil), a...)
		b[m[0]] ^= 0xff
		if !sameImage(a, b) {
			t.Fatal("maintained header field compared")
		}
	}
	for _, off := range []int{0, 18, 19, 28, 44, 100, 4095} {
		b := append([]byte(nil), a...)
		b[off] ^= 0xff
		if sameImage(a, b) {
			t.Fatalf("difference at %d ignored", off)
		}
	}
	if sameImage(a, a[:4000]) || sameImage(a[:50], a[:50]) {
		t.Fatal("length not checked")
	}
}
