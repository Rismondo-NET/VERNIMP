package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"

	"modernc.org/sqlite"
)

func liveImage(t *testing.T, db *DB) [32]byte {
	t.Helper()
	var got [32]byte
	count := 0
	err := db.WithFrozenImage(t.Context(), func(sum [32]byte) error {
		got = sum
		count++
		return nil
	})
	if err != nil || count != 1 || got == [32]byte{} {
		t.Fatal("snapshot not frozen exactly once")
	}
	return got
}

func liveFile(t *testing.T, path string) [32]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("standalone read failed")
	}
	defer clear(data)
	return sha256.Sum256(data)
}

func TestLiveGuardFrozenWAL(t *testing.T) {
	const marker = "guard-wal-stop"
	ctx := t.Context()
	if n := len(os.Args); n >= 4 && os.Args[n-3] == "--" && os.Args[n-2] == marker {
		path := os.Args[n-1]
		var calls atomic.Int32
		db, err := OpenGuardedExisting(ctx, path, func() bool { return calls.Add(1) == 1 })
		if err != nil {
			t.Fatal("child open failed")
		}
		if _, err := db.SQL().ExecContext(ctx, `INSERT INTO guard_wal VALUES(1,zeroblob(196608))`); err != nil {
			t.Fatal("child write refused")
		}
		image := liveImage(t, db)
		if calls.Load() != 1 || image != liveImage(t, db) || os.WriteFile(path+".pin", image[:], 0600) != nil {
			t.Fatal("unstable child image")
		}
		os.Exit(82) // deliberately leave the WAL uncheckpointed
	}
	path := filepath.Join(t.TempDir(), "image.db")
	base, err := Open(ctx, path)
	if err != nil {
		t.Fatal("fixture open failed")
	}
	_, err = base.SQL().ExecContext(ctx, `CREATE TABLE guard_wal(id INTEGER PRIMARY KEY,payload BLOB)`)
	if base.Close() != nil || err != nil {
		t.Fatal("fixture close failed")
	}
	before := liveFile(t, path)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLiveGuardFrozenWAL$", "--", marker, path)
	var exit *exec.ExitError
	if !errors.As(cmd.Run(), &exit) || exit.ExitCode() != 82 {
		t.Fatal("child failed before simulated crash")
	}
	raw, err := os.ReadFile(path + ".pin")
	if err != nil || len(raw) != 32 {
		t.Fatal("no independent image pin")
	}
	want := [32]byte(raw)
	wal, err := os.Stat(path + "-wal")
	if err != nil || wal.Size() <= 32 || liveFile(t, path) != before || before == want {
		t.Fatal("no committed WAL-only change")
	}
	var calls atomic.Int32
	refuse := func() bool { calls.Add(1); return false }
	db, err := OpenGuardedExisting(ctx, path, refuse)
	if err != nil {
		t.Fatal("crash recovery failed")
	}
	if liveImage(t, db) != want {
		t.Fatal("WAL recovery changed the frozen image")
	}
	var n int
	if db.SQL().QueryRowContext(ctx, `SELECT length(payload) FROM guard_wal WHERE id=1`).Scan(&n) != nil || n != 196608 {
		t.Fatal("WAL row missing")
	}
	var busy, frames, copied int
	if db.SQL().QueryRowContext(ctx, `PRAGMA main.wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &copied) != nil ||
		busy != 0 || frames != 0 || copied != 0 || liveImage(t, db) != want || liveFile(t, path) != want {
		t.Fatal("checkpoint changed the frozen image")
	}
	if db.Close() != nil || liveFile(t, path) != want {
		t.Fatal("close changed the checkpointed image")
	}
	again, err := OpenGuardedExisting(ctx, path, refuse)
	if err != nil || liveImage(t, again) != want || again.Close() != nil || calls.Load() != 0 {
		t.Fatal("reopen changed image or invoked commit")
	}
}

func TestLiveGuardFrozenRelease(t *testing.T) {
	ctx := t.Context()
	if !fitsFrozenImage(16384, 4096) || fitsFrozenImage(16385, 4096) || fitsFrozenImage(0, 4096) ||
		fitsFrozenImage(math.MaxInt64, 65536) || fitsFrozenImage(1, 0) || fitsFrozenImage(-1, 65536) {
		t.Fatal("snapshot allocation bound failed")
	}
	path := filepath.Join(t.TempDir(), "control.db")
	base, err := Open(ctx, path)
	if err != nil {
		t.Fatal("fixture failed")
	}
	unexpected := func([32]byte) error { t.Fatal("visitor reached"); return nil }
	if base.WithFrozenImage(ctx, unexpected) == nil || base.Close() != nil {
		t.Fatal("ordinary pool accepted")
	}
	db, err := OpenGuardedExisting(ctx, path, func() bool { return true })
	if err != nil {
		t.Fatal("guard failed")
	}
	defer db.Close()
	db.SQL().SetMaxOpenConns(1)
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	refuse := errors.New("visitor failed")
	err = db.WithFrozenImage(cancelled, func([32]byte) error { cancel(); return refuse })
	if !errors.Is(err, refuse) || !errors.Is(err, context.Canceled) || db.WithFrozenImage(cancelled, unexpected) == nil || db.WithFrozenImage(ctx, nil) == nil {
		t.Fatal("lost visitor failure or cancellation")
	}
	first := liveImage(t, db)
	if _, err := db.SQL().ExecContext(ctx, `CREATE TABLE guard_size(data BLOB)`); err != nil || first == liveImage(t, db) {
		t.Fatal("freeze retained lock or stale snapshot")
	}
	// A separate synthetic contender proves the visitor runs while the
	// snapshot owns the write reservation. Never enter the guarded pool here.
	other, err := OpenExisting(ctx, path)
	if err != nil {
		t.Fatal("second writer failed")
	}
	defer other.Close()
	other.SQL().SetMaxOpenConns(1)
	if _, err := other.SQL().ExecContext(ctx, "PRAGMA busy_timeout=0"); err != nil {
		t.Fatal("busy setting failed")
	}
	insert := func() error {
		_, err := other.SQL().ExecContext(ctx, "INSERT INTO guard_size VALUES(zeroblob(1))")
		return err
	}
	if err := db.WithFrozenImage(ctx, func([32]byte) error {
		var busy *sqlite.Error
		if !errors.As(insert(), &busy) || busy.Code() != 5 {
			return ErrConflict
		}
		return nil
	}); err != nil || insert() != nil {
		t.Fatal("writer reservation did not span exactly the visitor")
	}
}
