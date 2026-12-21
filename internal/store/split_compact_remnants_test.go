package store

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
)

// Only public, per-test byte patterns in a disposable F. A negative search
// says nothing about other encodings, other files or the underlying media.
func TestSplitCompactRemnants(t *testing.T) {
	ctx := t.Context()
	f := newInactiveFixture(t)
	path := f.db.Path()
	lock, err := instancelock.AcquireOffline(path+".lock", nil)
	platformOK(t, err)
	t.Cleanup(func() { platformOK(t, lock.Release()) })
	writer := inventoryTx(t, f.db.SQL())
	f.flip(t, writer)
	f.check(t, writer, f.tenant(), nil)
	platformOK(t, writer.Commit())
	platformOK(t, f.source.Rollback())
	platformOK(t, f.platform.Rollback())
	platformOK(t, f.staged.Close())
	platformOK(t, f.db.Close())

	baseline, closeBaseline := trialReader(t, path)
	f.checkCompact(t, baseline, nil)
	audit := trialAudit(t, baseline)
	closeBaseline()
	markers := [2][]byte{[]byte(NewID("public_fixture_short")), []byte(NewID("public_fixture_overflow"))}
	if scanRemnantFixture(t, path, "baseline", markers) != [4][2]bool{} {
		t.Fatal("unexpected marker in initial fixture")
	}

	// Force the first marker into main, then pin a snapshot before a separate
	// commit places the second one on overflow pages in the WAL.
	remnantWriter(t, path, func(conn *sql.Conn) {
		_, err := conn.ExecContext(ctx, `CREATE TABLE main.remnant_fixture(v BLOB)`)
		platformOK(t, err)
		_, err = conn.ExecContext(ctx, `INSERT INTO main.remnant_fixture VALUES(?)`, markers[0])
		platformOK(t, err)
		if trialCheckpoint(t, conn) != [3]int{} {
			t.Fatal("unconfirmed control checkpoint")
		}
	})
	pinned, closePinned := trialReader(t, path)
	if !inactiveCheck(ctx, pinned, `SELECT count(*)=1 AND v=? FROM main.remnant_fixture`, markers[0]) {
		t.Fatal("failed to pin the control row")
	}
	remnantWriter(t, path, func(conn *sql.Conn) {
		_, err := conn.ExecContext(ctx, `INSERT INTO main.remnant_fixture VALUES(?)`, bytes.Repeat(markers[1], 4096))
		platformOK(t, err)
	})
	control := scanRemnantFixture(t, path, "control", markers)
	if !control[0][0] || !control[1][1] {
		t.Fatal("missing positive control in main or WAL")
	}

	remnantWriter(t, path, func(conn *sql.Conn) {
		result, err := conn.ExecContext(ctx, `DELETE FROM main.remnant_fixture`)
		platformOK(t, err)
		n, err := result.RowsAffected()
		platformOK(t, err)
		if n != 2 {
			t.Fatal("expected exactly two synthetic rows")
		}
		_, err = conn.ExecContext(ctx, `DROP TABLE main.remnant_fixture`)
		platformOK(t, err)
	})
	pre, closePre := trialReader(t, path)
	f.check(t, pre, f.tenant(), nil)
	f.checkCompact(t, pre, ErrConflict)
	var free int64
	platformOK(t, pre.QueryRowContext(ctx, `PRAGMA main.freelist_count`).Scan(&free))
	if free <= 0 || trialAudit(t, pre) != audit {
		t.Fatal("expected free pages and unchanged synthetic audit")
	}
	closePre()
	// A new reader already sees F without the test table. Old bytes can still
	// be visible with no writer open. Never compact with this reader pinned.
	stale := scanRemnantFixture(t, path, "deleted-pinned", markers)
	if !stale[0][0] || !stale[1][1] {
		t.Fatal("expected both positive controls while the old reader is pinned")
	}
	closePinned()
	scanRemnantFixture(t, path, "before-compaction", markers)

	remnantWriter(t, path, func(conn *sql.Conn) {
		if trialCheckpoint(t, conn) != [3]int{} {
			t.Fatal("unconfirmed first checkpoint")
		}
	})
	// Separate checkpoint/close from VACUUM: the patterns may already be
	// absent while the freelist still rules out the compact state.
	scanRemnantFixture(t, path, "checkpoint-only", markers)
	remnantWriter(t, path, func(conn *sql.Conn) {
		var remaining int64
		platformOK(t, conn.QueryRowContext(ctx, `PRAGMA main.freelist_count`).Scan(&remaining))
		if remaining != free {
			t.Fatal("unexpected freelist change before VACUUM")
		}
		t.Logf("free pages before VACUUM: %d", remaining)
		_, err := conn.ExecContext(ctx, `VACUUM main`)
		platformOK(t, err)
		if trialCheckpoint(t, conn) != [3]int{} {
			t.Fatal("unconfirmed final checkpoint")
		}
	})
	// Observe the closed file set before a new SQLite open can affect it.
	if scanRemnantFixture(t, path, "after-compaction", markers) != [4][2]bool{} {
		t.Fatal("found a full synthetic marker after compaction")
	}
	post, closePost := trialReader(t, path)
	f.checkCompact(t, post, nil)
	if trialAudit(t, post) != audit {
		t.Fatal("synthetic audit changed after compaction")
	}
	closePost()
}

func remnantWriter(t *testing.T, path string, run func(*sql.Conn)) {
	t.Helper()
	ctx := t.Context()
	db, err := OpenExisting(ctx, path)
	platformOK(t, err)
	defer func() { platformOK(t, db.Close()) }()
	conn, err := db.SQL().Conn(ctx)
	platformOK(t, err)
	defer func() { platformOK(t, conn.Close()) }()
	var mode string
	var secure int
	platformOK(t, conn.QueryRowContext(ctx, `PRAGMA main.journal_mode`).Scan(&mode))
	platformOK(t, conn.QueryRowContext(ctx, `PRAGMA main.secure_delete`).Scan(&secure))
	if mode != "wal" || secure != 1 {
		t.Fatal("expected WAL and secure_delete enabled")
	}
	_, err = conn.ExecContext(ctx, `PRAGMA busy_timeout=0`)
	platformOK(t, err)
	run(conn)
}

// Missing optional files are not negative reads. Report presence and hits
// separately, never log bytes, and fail on any other access error.
func scanRemnantFixture(t *testing.T, path, stage string, markers [2][]byte) [4][2]bool {
	t.Helper()
	var hits [4][2]bool
	for i, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		name := path + suffix
		info, err := os.Lstat(name)
		if i != 0 && errors.Is(err, os.ErrNotExist) {
			t.Logf("%s main%s: absent", stage, suffix)
			continue
		}
		platformOK(t, err)
		if !info.Mode().IsRegular() || (i == 0 && info.Size() == 0) {
			t.Fatal("unexpected fixture file")
		}
		data, err := os.ReadFile(name)
		platformOK(t, err)
		if int64(len(data)) != info.Size() {
			t.Fatal("fixture file size changed while reading")
		}
		for j, marker := range markers {
			hits[i][j] = bytes.Contains(data, marker)
		}
		clear(data)
		t.Logf("%s main%s: bytes=%d short=%t overflow=%t", stage, suffix, info.Size(), hits[i][0], hits[i][1])
	}
	return hits
}
