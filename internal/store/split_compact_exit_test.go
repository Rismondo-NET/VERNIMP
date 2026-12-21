package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
)

const compactExitChild = "synthetic-compact-writer"

// Only synthetic identities and audit metadata cross the pipe, before the
// first checkpoint. The child never accepts a database path from its caller.
type compactExitPin struct {
	Path, Cell, Attempt, Approval string
	Role                          DatabaseRole
	Audit                         string
	Free                          int64
}

func TestSplitCompactExit(t *testing.T) {
	if n := len(os.Args); n >= 4 && os.Args[n-3] == "--" && os.Args[n-2] == compactExitChild {
		compactExitWriter(t, os.Args[n-1])
		t.Fatal("writer missed interruption")
	}
	for _, tc := range []struct {
		stage   string
		code    int
		compact bool
		walData bool
	}{
		{"before-first", 80, false, true},
		{"after-first", 81, false, false},
		{"after-vacuum", 82, true, true},
		{"after-last", 83, true, false},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			pin := runCompactExit(t, tc.stage, tc.code)
			lock, err := instancelock.AcquireOffline(pin.Path+".lock", nil)
			platformOK(t, err)
			t.Cleanup(func() { platformOK(t, lock.Release()) })

			// Observe the file before the first SQLite open after process loss.
			// The parent never opens a writer, checkpoints or repeats VACUUM.
			wal := compactExitWAL(t, pin.Path)
			reader, closeReader := trialReader(t, pin.Path)
			ctx := t.Context()
			platformOK(t, CheckSplitInactive(ctx, reader, pin.Role, pin.Role.PlatformInstanceID, pin.Attempt, pin.Approval))
			if !inactiveCheck(ctx, reader, `PRAGMA query_only`) ||
				!inactiveCheck(ctx, reader, `SELECT instance_id=? FROM main.instance WHERE id=1`, pin.Cell) ||
				trialAudit(t, reader) != pin.Audit {
				t.Fatal("changed reader mode, cell identity or synthetic audit")
			}
			var free int64
			platformOK(t, reader.QueryRowContext(ctx, `PRAGMA main.freelist_count`).Scan(&free))
			result := CheckSplitCompact(ctx, reader, pin.Role, pin.Cell, pin.Attempt, pin.Approval)
			closeReader()
			after := compactExitWAL(t, pin.Path)
			t.Logf("exit=%d free=%d->%d compact=%t audit=unchanged WAL bytes before/after reader=%d/%d", tc.code, pin.Free, free, result == nil, wal, after)
			if tc.compact {
				if result != nil || free != 0 {
					t.Fatal("expected compact logical F after VACUUM")
				}
			} else if result != ErrConflict || free != pin.Free {
				t.Fatal("expected original free pages and refusal before VACUUM")
			}
			if wal < 0 || (wal > 0) != tc.walData || after != wal {
				t.Fatal("unexpected WAL length at interruption or after readback")
			}
		})
	}
}

func runCompactExit(t *testing.T, stage string, code int) compactExitPin {
	t.Helper()
	exe, err := os.Executable()
	platformOK(t, err)
	scratch := t.TempDir()
	ctx, cancel := clock.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSplitCompactExit$", "--", compactExitChild, stage)
	cmd.Dir = scratch
	cmd.Env = []string{"TEMP=" + scratch, "TMP=" + scratch, "TMPDIR=" + scratch}
	raw, err := cmd.Output()
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != code {
		t.Fatalf("writer did not reach requested exit %d: %v", code, err)
	}
	var pin compactExitPin
	if json.Unmarshal(raw, &pin) != nil || pin.Free <= 0 || pin.Audit == "" || filepath.Base(pin.Path) != "v.db" {
		t.Fatal("missing synthetic pre-checkpoint observation")
	}
	rel, err := filepath.Rel(scratch, pin.Path)
	if err != nil || !filepath.IsLocal(rel) {
		t.Fatal("unexpected test database location")
	}
	return pin
}

// Each boundary ends the test process with the connection and lock still
// open, bypassing deferred closes. No interruption is inside a SQL statement.
func compactExitWriter(t *testing.T, stage string) {
	ctx := t.Context()
	// This process runs only one exit case. Apply every migration locally,
	// but materialize only the latest schema, not the upgrade-test snapshots.
	latest, err := LatestSchemaVersion()
	platformOK(t, err)
	snaps, err := buildReferenceSnapshots([]int{latest})
	platformOK(t, err)
	data, err := emptySchemaFrom(snaps)
	platformOK(t, err)
	f := populateInactiveFixture(t, openStoreImage(t, data), openStoreImage(t, data))
	path := f.db.Path()
	lock, err := instancelock.AcquireOffline(path+".lock", nil)
	platformOK(t, err)
	defer lock.Release()
	writer := inventoryTx(t, f.db.SQL())
	f.flip(t, writer)
	f.check(t, writer, f.tenant(), nil)
	platformOK(t, writer.Commit())
	platformOK(t, f.source.Rollback())
	platformOK(t, f.platform.Rollback())
	platformOK(t, f.staged.Close())
	platformOK(t, f.db.Close())

	remnantWriter(t, path, func(conn *sql.Conn) {
		_, err := conn.ExecContext(ctx, `CREATE TABLE main.exit_padding(v BLOB);
			INSERT INTO main.exit_padding VALUES(zeroblob(262144)); DROP TABLE main.exit_padding`)
		platformOK(t, err)
		pre, closePre := trialReader(t, path)
		f.check(t, pre, f.tenant(), nil)
		f.checkCompact(t, pre, ErrConflict)
		pin := compactExitPin{Path: path, Cell: f.cell, Attempt: f.attempt, Approval: f.approval,
			Role: f.tenant(), Audit: trialAudit(t, pre)}
		platformOK(t, pre.QueryRowContext(ctx, `PRAGMA main.freelist_count`).Scan(&pin.Free))
		closePre()
		if pin.Free <= 0 {
			t.Fatal("no free pages in synthetic exit fixture")
		}
		platformOK(t, json.NewEncoder(os.Stdout).Encode(pin))
		if stage == "before-first" {
			os.Exit(80)
		}
		if trialCheckpoint(t, conn) != [3]int{} {
			t.Fatal("unconfirmed first checkpoint")
		}
		if stage == "after-first" {
			os.Exit(81)
		}
		_, err = conn.ExecContext(ctx, `VACUUM main`)
		platformOK(t, err)
		if stage == "after-vacuum" {
			os.Exit(82)
		}
		if trialCheckpoint(t, conn) != [3]int{} {
			t.Fatal("unconfirmed final checkpoint")
		}
		if stage == "after-last" {
			os.Exit(83)
		}
	})
}

// -1 distinguishes an absent WAL from a present, empty file.
func compactExitWAL(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Lstat(path + "-wal")
	if errors.Is(err, os.ErrNotExist) {
		return -1
	}
	platformOK(t, err)
	if !info.Mode().IsRegular() {
		t.Fatal("unexpected WAL file type")
	}
	return info.Size()
}
