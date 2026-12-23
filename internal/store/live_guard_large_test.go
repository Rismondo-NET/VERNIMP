package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// The digest of a live database has to work for any size a tenant reaches.
// 72 MiB exceeds the former fixed limit of 64 MiB.
func TestLiveGuardFrozenLargeDatabase(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "large.db")
	base, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := base.SQL().ExecContext(ctx, `CREATE TABLE guard_large(id INTEGER PRIMARY KEY,payload BLOB)`); err != nil {
		t.Fatal(err)
	}
	if err := base.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := OpenGuardedExisting(ctx, path, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i := range 9 {
		if _, err := db.SQL().ExecContext(ctx, `INSERT INTO guard_large VALUES(?,randomblob(8388608))`, i); err != nil {
			t.Fatal(err)
		}
	}
	// Pages of the last commit are still in the WAL here.
	want := liveImage(t, db)
	reader, err := OpenReadOnly(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reader.CommittedDigest(ctx); err != nil || got != want || reader.Close() != nil {
		t.Fatal("read-only digest differs", err)
	}
	var busy, frames, copied int
	if err := db.SQL().QueryRowContext(ctx, `PRAGMA main.wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &copied); err != nil || busy != 0 {
		t.Fatal("checkpoint failed", err)
	}
	if liveFile(t, path) != want || liveImage(t, db) != want {
		t.Fatal("digest differs from the checkpointed file")
	}
}

// A commit during the read must refuse the image, not describe a state that
// no longer exists.
func TestLiveGuardFrozenOutdated(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "outdated.db")
	base, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := base.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := OpenGuardedExisting(ctx, path, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.SQL().ExecContext(ctx, `CREATE TABLE guard_late(id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	visited := false
	err = db.readImage(ctx, func(conn *sql.Conn, _ [32]byte) error {
		if _, err := db.SQL().ExecContext(ctx, `INSERT INTO guard_late VALUES(1)`); err != nil {
			t.Fatal("a reader blocked a writer:", err)
		}
		_, err := conn.ExecContext(ctx, "DELETE FROM main.sqlite_sequence WHERE 0")
		visited = err == nil
		return err
	})
	if err == nil || visited {
		t.Fatal("outdated image accepted")
	}
}
