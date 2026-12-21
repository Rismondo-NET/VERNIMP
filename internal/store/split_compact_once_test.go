package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
)

// Give each case its own closed F image, offline lock and existing-file writer.
func compactOnceFixture(t *testing.T, img splitFixtureImage) inactiveFixture {
	t.Helper()
	f := img.identities()
	path := filepath.Join(t.TempDir(), "cell.db")
	platformOK(t, os.WriteFile(path, img.data, 0o600))
	lock, err := instancelock.AcquireOffline(path+".lock", nil)
	platformOK(t, err)
	t.Cleanup(func() { platformOK(t, lock.Release()) })
	writer, err := OpenExisting(t.Context(), path)
	platformOK(t, err)
	t.Cleanup(func() { _ = writer.Close() })
	f.db = writer
	return f
}

func compactOnceFree(t *testing.T, db *DB) int64 {
	t.Helper()
	var free int64
	platformOK(t, db.SQL().QueryRowContext(t.Context(), `PRAGMA main.freelist_count`).Scan(&free))
	return free
}

func compactOncePad(t *testing.T, db *DB) int64 {
	t.Helper()
	migrationFixtures(t, db, `CREATE TABLE main.once_padding(v BLOB);
		INSERT INTO main.once_padding VALUES(zeroblob(262144)); DROP TABLE main.once_padding`)
	free := compactOnceFree(t, db)
	if free <= 0 || compactExitWAL(t, db.Path()) <= 0 {
		t.Fatal("expected both free pages and pending WAL frames")
	}
	return free
}

func (f inactiveFixture) compactOnce(t *testing.T) error {
	t.Helper()
	return CompactSplitCell(t.Context(), f.db, f.tenant(), f.cell, f.attempt, f.approval)
}

func TestCompactSplitCellIsolation(t *testing.T) {
	seed := compactCellFixture(t)
	img := takeSplitImage(t, seed, seed.db)
	f, other := compactOnceFixture(t, img), compactOnceFixture(t, img)
	free := compactOncePad(t, f.db)
	otherFree := compactOncePad(t, other.db)
	otherWAL := compactExitWAL(t, other.db.Path())
	pre, done := trialReader(t, f.db.Path())
	f.check(t, pre, f.tenant(), nil)
	f.checkCompact(t, pre, ErrConflict)
	audit := trialAudit(t, pre)
	done()
	platformOK(t, f.compactOnce(t))
	// Observe the last TRUNCATE before Close could checkpoint on its own.
	if compactExitWAL(t, f.db.Path()) != 0 || compactOnceFree(t, f.db) != 0 || f.db.SQL().Stats().InUse != 0 {
		t.Fatal("writer did not release a compacted cell with an empty WAL")
	}
	if otherFree != compactOnceFree(t, other.db) || otherWAL != compactExitWAL(t, other.db.Path()) {
		t.Fatal("compacted another file with the same identities")
	}
	if f.compactOnce(t) != ErrConflict {
		t.Fatal("replayed successful effect")
	}
	platformOK(t, f.db.Close())
	post, closePost := trialReader(t, f.db.Path())
	defer closePost()
	f.checkCompact(t, post, nil)
	if trialAudit(t, post) != audit {
		t.Fatal("audit changed")
	}
	t.Logf("free pages %d -> 0; independent copy retained %d", free, otherFree)
}

func TestCompactSplitCellBusy(t *testing.T) {
	seed := compactCellFixture(t)
	img := takeSplitImage(t, seed, seed.db)
	f := compactOnceFixture(t, img)
	pinned, release := trialReader(t, f.db.Path())
	f.checkCompact(t, pinned, nil)
	free := compactOncePad(t, f.db)
	if f.compactOnce(t) != ErrConflict {
		t.Fatal("accepted a pinned checkpoint")
	}
	var timeout int
	platformOK(t, f.db.SQL().QueryRowContext(t.Context(), `PRAGMA busy_timeout`).Scan(&timeout))
	if timeout != 0 || compactExitWAL(t, f.db.Path()) <= 0 || compactOnceFree(t, f.db) != free {
		t.Fatal("wait enabled, WAL truncated or VACUUM ran after busy checkpoint")
	}
	release()
	if f.compactOnce(t) != ErrConflict || compactOnceFree(t, f.db) != free {
		t.Fatal("retried after the reader left")
	}
	platformOK(t, f.db.Close())
	fresh, done := trialReader(t, f.db.Path())
	defer done()
	f.check(t, fresh, f.tenant(), nil)
	f.checkCompact(t, fresh, ErrConflict)
	t.Logf("blocked first checkpoint: %d free pages retained, timeout %d", free, timeout)
}

func TestCompactSplitCellState(t *testing.T) {
	seed := compactCellFixture(t)
	img := takeSplitImage(t, seed, seed.db)
	for name, change := range map[string]string{
		"completed":   `UPDATE main.split_attempts SET phase='completed',revision=4`,
		"changed":     `PRAGMA ignore_check_constraints=ON; UPDATE main.split_attempts SET changed_ms=0; PRAGMA ignore_check_constraints=OFF`,
		"spent":       `UPDATE main.approvals SET used_by='other'`,
		"work":        `UPDATE main.heartbeat_settings SET next_attempt_ms=1`,
		"actual-role": `UPDATE main.database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`,
		"actual-cell": `UPDATE main.instance SET instance_id='inst_'||lower(hex(randomblob(12)))`,
		"read-only":   `PRAGMA query_only=ON`,
		"dirty":       `PRAGMA read_uncommitted=ON`,
		"deferred":    `PRAGMA defer_foreign_keys=ON`,
		"fk-off":      `PRAGMA foreign_keys=OFF`,
		"unchecked":   `PRAGMA ignore_check_constraints=ON`,
		"trusted":     `PRAGMA trusted_schema=ON`,
		"writable":    `PRAGMA writable_schema=ON`,
		"sync-off":    `PRAGMA synchronous=OFF`,
		"insecure":    `PRAGMA secure_delete=OFF`,
		"temp":        `CREATE TEMP TABLE instance(v)`,
		"attached":    `ATTACH DATABASE ':memory:' AS other`,
	} {
		t.Run(name, func(t *testing.T) {
			f := compactOnceFixture(t, img)
			free := compactOncePad(t, f.db)
			migrationFixtures(t, f.db, change)
			wal := compactExitWAL(t, f.db.Path())
			if f.compactOnce(t) != ErrConflict || compactExitWAL(t, f.db.Path()) != wal || compactOnceFree(t, f.db) != free {
				t.Fatal("state or connection drift reached the first checkpoint")
			}
		})
	}
}

func TestCompactSplitCellWriter(t *testing.T) {
	seed := compactCellFixture(t)
	img := takeSplitImage(t, seed, seed.db)
	t.Run("no-free-pages", func(t *testing.T) {
		f := compactOnceFixture(t, img)
		if compactOnceFree(t, f.db) != 0 {
			t.Fatal("expected an already empty freelist")
		}
		// A fresh reservation still requires the effect, not a freelist shortcut.
		var before, after int
		platformOK(t, f.db.SQL().QueryRowContext(t.Context(), `PRAGMA main.schema_version`).Scan(&before))
		platformOK(t, f.compactOnce(t))
		platformOK(t, f.db.SQL().QueryRowContext(t.Context(), `PRAGMA main.schema_version`).Scan(&after))
		if after != before+1 || compactExitWAL(t, f.db.Path()) != 0 {
			t.Fatal("expected exactly one VACUUM and a final checkpoint")
		}
	})
	t.Run("non-wal", func(t *testing.T) {
		f := compactOnceFixture(t, img)
		free := compactOncePad(t, f.db)
		var mode string
		platformOK(t, f.db.SQL().QueryRowContext(t.Context(), `PRAGMA main.journal_mode=DELETE`).Scan(&mode))
		if mode != "delete" || f.compactOnce(t) != ErrConflict || compactOnceFree(t, f.db) != free {
			t.Fatal("non-WAL file not refused")
		}
		platformOK(t, f.db.SQL().QueryRowContext(t.Context(), `PRAGMA main.journal_mode`).Scan(&mode))
		if mode != "delete" {
			t.Fatal("changed journal mode")
		}
	})
	t.Run("writer-busy", func(t *testing.T) {
		f := compactOnceFixture(t, img)
		free := compactOncePad(t, f.db)
		wal := compactExitWAL(t, f.db.Path())
		other, err := OpenExisting(t.Context(), f.db.Path())
		platformOK(t, err)
		defer other.Close()
		tx := inventoryTx(t, other.SQL())
		defer tx.Rollback()
		if f.compactOnce(t) != ErrConflict || compactExitWAL(t, f.db.Path()) != wal || compactOnceFree(t, f.db) != free {
			t.Fatal("busy writer not refused before the first checkpoint")
		}
	})
	t.Run("borrowed", func(t *testing.T) {
		f := compactOnceFixture(t, img)
		conn, err := f.db.SQL().Conn(t.Context())
		platformOK(t, err)
		defer conn.Close()
		if f.compactOnce(t) != ErrConflict {
			t.Fatal("used a second connection")
		}
	})
	t.Run("reader", func(t *testing.T) {
		f := compactOnceFixture(t, img)
		free := compactOncePad(t, f.db)
		reader, err := OpenReadOnly(t.Context(), f.db.Path())
		platformOK(t, err)
		defer reader.Close()
		if CompactSplitCell(t.Context(), reader, f.tenant(), f.cell, f.attempt, f.approval) != ErrConflict ||
			compactOnceFree(t, f.db) != free {
			t.Fatal("accepted a reader")
		}
	})
}

func TestCompactSplitCellInputs(t *testing.T) {
	seed := compactCellFixture(t)
	img := takeSplitImage(t, seed, seed.db)
	ctx := t.Context()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, db := range []*DB{nil, {}, seed.db} {
		if CompactSplitCell(ctx, db, seed.tenant(), seed.cell, seed.attempt, seed.approval) != ErrConflict {
			t.Fatal("accepted unavailable writer")
		}
	}
	for _, tc := range []struct {
		name                    string
		ctx                     context.Context
		role                    DatabaseRole
		cell, attempt, approval string
	}{
		{"nil-context", nil, seed.tenant(), seed.cell, seed.attempt, seed.approval},
		{"canceled", canceled, seed.tenant(), seed.cell, seed.attempt, seed.approval},
		{"combined", ctx, DatabaseRole{Role: "combined"}, seed.cell, seed.attempt, seed.approval},
		{"platform", ctx, DatabaseRole{Role: "platform", Preparing: true}, seed.cell, seed.attempt, seed.approval},
		{"preparing", ctx, DatabaseRole{Role: "tenant", Preparing: true, TenantID: projectTenant, PlatformInstanceID: seed.installation}, seed.cell, seed.attempt, seed.approval},
		{"tenant", ctx, DatabaseRole{Role: "tenant", TenantID: NewID("tenant"), PlatformInstanceID: seed.installation}, seed.cell, seed.attempt, seed.approval},
		{"platform-id", ctx, DatabaseRole{Role: "tenant", TenantID: projectTenant, PlatformInstanceID: NewID("inst")}, seed.cell, seed.attempt, seed.approval},
		{"same-id", ctx, seed.tenant(), seed.installation, seed.attempt, seed.approval},
		{"cell", ctx, seed.tenant(), NewID("inst"), seed.attempt, seed.approval},
		{"attempt", ctx, seed.tenant(), seed.cell, NewID("split"), seed.approval},
		{"approval", ctx, seed.tenant(), seed.cell, seed.attempt, NewID("apv")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := compactOnceFixture(t, img)
			free := compactOncePad(t, f.db)
			wal := compactExitWAL(t, f.db.Path())
			if CompactSplitCell(tc.ctx, f.db, tc.role, tc.cell, tc.attempt, tc.approval) != ErrConflict ||
				compactExitWAL(t, f.db.Path()) != wal || compactOnceFree(t, f.db) != free {
				t.Fatal("invalid binding did not stop before the first checkpoint")
			}
		})
	}
}
