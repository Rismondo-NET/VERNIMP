package store

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
)

// Test only: both branches create their own disposable F. Neither a successful
// checkpoint nor a smaller database proves physical erasure.
func TestSplitCompactTrial(t *testing.T) {
	for _, tc := range []struct {
		name string
		pin  bool
	}{{"offline", false}, {"open-reader", true}} {
		t.Run(tc.name, func(t *testing.T) {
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

			// Pin an actual read snapshot before the later WAL frames.
			reader, closeReader := trialReader(t, path)
			f.checkCompact(t, reader, nil)
			audit := trialAudit(t, reader)
			if !tc.pin {
				closeReader()
			}
			free := trialCompact(t, f, tc.pin)
			if tc.pin {
				f.checkCompact(t, reader, nil) // old view, not a readback
				closeReader()
			}

			other, err := instancelock.AcquireOffline(path+".lock", nil)
			if err == nil {
				platformOK(t, other.Release())
				t.Fatal("lost offline lock before fresh readback")
			}
			if !errors.Is(err, instancelock.ErrHeld) {
				t.Fatal("could not confirm offline lock")
			}
			post, closePost := trialReader(t, path)
			f.check(t, post, f.tenant(), nil)
			if trialAudit(t, post) != audit {
				t.Fatal("synthetic audit rows changed")
			}
			var after int64
			platformOK(t, post.QueryRowContext(t.Context(), `PRAGMA main.freelist_count`).Scan(&after))
			t.Logf("free pages: %d -> %d", free, after)
			if tc.pin {
				if after != free {
					t.Fatal("blocked trial changed the freelist")
				}
				f.checkCompact(t, post, ErrConflict)
			} else {
				f.checkCompact(t, post, nil)
			}
			closePost()
		})
	}
}

func trialReader(t *testing.T, path string) (*sql.Tx, func()) {
	t.Helper()
	db, err := OpenReadOnly(t.Context(), path)
	platformOK(t, err)
	t.Cleanup(func() { _ = db.Close() })
	tx := inventoryTx(t, db.SQL())
	return tx, func() {
		platformOK(t, tx.Rollback())
		platformOK(t, db.Close())
	}
}

// Use a single connection outside any transaction for the two checkpoints and
// VACUUM. Return the starting freelist size only after closing the writer.
func trialCompact(t *testing.T, f inactiveFixture, pinned bool) int64 {
	t.Helper()
	ctx, path := t.Context(), f.db.Path()
	db, err := OpenExisting(ctx, path)
	platformOK(t, err)
	defer func() { platformOK(t, db.Close()) }()
	conn, err := db.SQL().Conn(ctx)
	platformOK(t, err)
	defer func() { platformOK(t, conn.Close()) }()
	var mode string
	platformOK(t, conn.QueryRowContext(ctx, `PRAGMA main.journal_mode`).Scan(&mode))
	if mode != "wal" {
		t.Fatal("expected a WAL fixture")
	}
	// Leave free pages without touching any F records. Do not wait for a reader.
	_, err = conn.ExecContext(ctx, `PRAGMA busy_timeout=0;
		CREATE TABLE main.trial_padding(v BLOB);
		INSERT INTO main.trial_padding VALUES(zeroblob(262144));
		DROP TABLE main.trial_padding`)
	platformOK(t, err)
	var free int64
	platformOK(t, conn.QueryRowContext(ctx, `PRAGMA main.freelist_count`).Scan(&free))
	if free <= 0 {
		t.Fatal("trial did not create free pages")
	}
	pre, closePre := trialReader(t, path)
	f.check(t, pre, f.tenant(), nil)
	f.checkCompact(t, pre, ErrConflict)
	closePre()

	first := trialCheckpoint(t, conn)
	if first != [3]int{} {
		if !pinned || first[0] != 1 || first[1] <= 0 || first[2] < 0 || first[2] >= first[1] {
			t.Fatal("unexpected first checkpoint result")
		}
		return free // No VACUUM, retry or second checkpoint on this path.
	}
	if pinned {
		t.Fatal("checkpoint did not detect the pinned reader")
	}
	_, err = conn.ExecContext(ctx, `VACUUM main`)
	platformOK(t, err)
	if trialCheckpoint(t, conn) != [3]int{} {
		t.Fatal("unconfirmed checkpoint after VACUUM")
	}
	return free
}

func trialCheckpoint(t *testing.T, conn *sql.Conn) [3]int {
	t.Helper()
	var result [3]int
	platformOK(t, conn.QueryRowContext(t.Context(), `PRAGMA main.wal_checkpoint(TRUNCATE)`).Scan(&result[0], &result[1], &result[2]))
	t.Logf("checkpoint (busy, frames, copied): %v", result)
	return result
}

// Compare all synthetic audit columns, not just the row count or last event.
func trialAudit(t *testing.T, tx *sql.Tx) string {
	t.Helper()
	var events string
	platformOK(t, tx.QueryRowContext(t.Context(), `SELECT json_group_array(json_array(
		seq,ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash))
		FROM (SELECT * FROM main.audit_log ORDER BY seq)`).Scan(&events))
	return events
}
