package installer

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

// linuxTestHost is the native host on a temporary tree. The file is compiled on
// every platform, so each test returns at once where there is no native host.
func linuxTestHost(t *testing.T) (platformHost, owner) {
	t.Helper()
	return tempLinuxHost(t)
}

// seam gives a copy of h with one test hook set.
func seam(h platformHost, f func(*hostTuning)) platformHost { return h.tune(f) }

// within fails the test when f has not returned in time. A root command that
// hangs on a FIFO is the failure being guarded against.
// mkfifo makes a named pipe. Only the Linux tests call it.
func mkfifo(t *testing.T, name string) {
	t.Helper()
	require(t, exec.Command("/usr/bin/mkfifo", "--", name).Run())
}

func within(t *testing.T, limit time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	ctx, cancel := clock.WithTimeout(context.Background(), limit)
	defer cancel()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatalf("%s did not finish within %s", what, limit)
	}
}

func makeInstanceDatabase(t *testing.T, name, instance string) {
	t.Helper()
	ctx := context.Background()
	dbfixture.Seed(t, name)
	db, err := store.Open(ctx, name)
	require(t, err)
	require(t, store.CreateInstance(ctx, db.SQL(), instance, fakeClock().Now()))
	require(t, db.Close())
}

func scratchNames(t *testing.T, parent string) []string {
	t.Helper()
	entries, err := os.ReadDir(parent)
	require(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// The service owns the data directory and can change what any name in it
// points at while root reads the database. SQLite must never be handed a path
// the service controls: it reads a private copy of the bytes of the descriptor
// that was checked.
func TestLinuxDatabaseInstanceReadsTheCheckedDescriptorNotAPath(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		return // the native host exists only on Linux
	}
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		decoy func(t *testing.T, name string)
	}{
		{"another database where the kernel names the unlinked file", func(t *testing.T, name string) {
			makeInstanceDatabase(t, name, "inst_ffffffff")
		}},
		{"a FIFO where the kernel names the unlinked file", func(t *testing.T, name string) {
			mkfifo(t, name)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := linuxTestHost(t)
			root, _ := h.trustPolicy()
			dir := filepath.Join(root, "data")
			require(t, os.Mkdir(dir, 0o700))
			database := filepath.Join(dir, dbName)
			makeInstanceDatabase(t, database, "inst_aaaaaaaa")
			state, err := h.inspect(dir)
			require(t, err)
			// The moment between the checks and SQLite: the service unlinks the
			// database and puts something else at the text /proc shows for it.
			h = seam(h, func(x *hostTuning) {
				x.afterDatabaseOpen = func(string) {
					require(t, os.Remove(database))
					tc.decoy(t, database+" (deleted)")
				}
			})
			var id string
			within(t, 20*time.Second, "databaseInstance", func() { id, _, err = h.databaseInstance(ctx, dir, state, databaseCopy(dir)) })
			if err != nil || id != "inst_aaaaaaaa" {
				t.Fatalf("read %q (%v), want the instance of the descriptor that was checked", id, err)
			}
		})
	}
}

// The same swap as a race against the unmodified code path: the service renames
// the real database aside and puts a link to a database elsewhere in its place.
// No call may ever report the foreign instance.
func TestLinuxDatabaseInstanceNeverReadsAForeignFileUnderARace(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		return // the native host exists only on Linux
	}
	ctx := context.Background()
	h, _ := linuxTestHost(t)
	root, _ := h.trustPolicy()
	dir := filepath.Join(root, "data")
	require(t, os.Mkdir(dir, 0o700))
	database := filepath.Join(dir, dbName)
	foreign := filepath.Join(root, "foreign.db")
	makeInstanceDatabase(t, database, "inst_aaaaaaaa")
	makeInstanceDatabase(t, foreign, "inst_ffffffff")
	state, err := h.inspect(dir)
	require(t, err)
	var stop atomic.Bool
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		aside := database + ".aside"
		for !stop.Load() {
			if os.Rename(database, aside) != nil {
				continue
			}
			_ = os.Symlink(foreign, database)
			_ = os.Remove(database)
			_ = os.Rename(aside, database)
		}
	}()
	defer func() { stop.Store(true); <-finished }()
	for i := 0; i < 300; i++ {
		id, _, err := h.databaseInstance(ctx, dir, state, databaseCopy(dir))
		if err == nil && id != "inst_aaaaaaaa" {
			t.Fatalf("call %d read %q, a file outside the data directory", i, id)
		}
	}
}

// A FIFO (or any non-regular file) at the database name is refused before
// anything is read from it, so root does not wait for a writer that never comes.
func TestLinuxDatabaseInstanceRefusesAFIFOWithoutHanging(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		return // the native host exists only on Linux
	}
	h, _ := linuxTestHost(t)
	root, _ := h.trustPolicy()
	dir := filepath.Join(root, "data")
	require(t, os.Mkdir(dir, 0o700))
	mkfifo(t, filepath.Join(dir, dbName))
	state, err := h.inspect(dir)
	require(t, err)
	within(t, 10*time.Second, "databaseInstance on a FIFO", func() {
		if id, _, err := h.databaseInstance(context.Background(), dir, state, databaseCopy(dir)); err == nil {
			t.Errorf("a FIFO gave %q", id)
		}
	})
	if names := scratchNames(t, root); len(names) != 1 || names[0] != "data" {
		t.Fatalf("a refused database left files next to the data directory: %v", names)
	}
}

// What root copies is bounded, and the copy never survives, on any path.
func TestLinuxDatabaseInstanceCopyIsBoundedPrivateAndRemoved(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		return // the native host exists only on Linux
	}
	ctx := context.Background()
	h, _ := linuxTestHost(t)
	root, _ := h.trustPolicy()
	dir := filepath.Join(root, "data")
	require(t, os.Mkdir(dir, 0o700))
	database := filepath.Join(dir, dbName)
	makeInstanceDatabase(t, database, "inst_aaaaaaaa")
	state, err := h.inspect(dir)
	require(t, err)
	scratch := filepath.Join(root, databaseScratch)

	// While SQLite reads, the copy is a 0600 file in a 0700 directory.
	var seen bool
	probe := seam(h, func(x *hostTuning) {
		x.afterDatabaseOpen = func(string) {
			// Plant a leftover of an interrupted run: it must be replaced, not trusted.
			require(t, os.Mkdir(scratch, 0o700))
			require(t, os.WriteFile(filepath.Join(scratch, dbName), bytes.Repeat([]byte("stale"), 100), 0o600))
			seen = true
		}
	})
	id, _, err := probe.databaseInstance(ctx, dir, state, databaseCopy(dir))
	if err != nil || id != "inst_aaaaaaaa" || !seen {
		t.Fatalf("a leftover copy broke the read: %q %v", id, err)
	}
	if names := scratchNames(t, root); len(names) != 1 {
		t.Fatalf("the copy was left behind: %v", names)
	}

	// Garbage and a wrong instance ID are refused and leave nothing either.
	require(t, os.Rename(database, database+".real"))
	require(t, os.WriteFile(database, bytes.Repeat([]byte("not sqlite "), 500), 0o600))
	if _, _, err := h.databaseInstance(ctx, dir, state, databaseCopy(dir)); err == nil {
		t.Fatal("garbage accepted")
	}
	if names := scratchNames(t, root); len(names) != 1 {
		t.Fatalf("the copy of a refused database was left behind: %v", names)
	}

	// A valid database padded over the cap is refused before a byte is copied;
	// without the cap it would be read and answered.
	require(t, os.Remove(database))
	valid, err := os.ReadFile(database + ".real")
	require(t, err)
	require(t, os.WriteFile(database, valid, 0o600))
	f, err := os.OpenFile(database, os.O_WRONLY, 0o600)
	require(t, err)
	require(t, f.Truncate(maxDatabaseCopy+1))
	require(t, f.Close())
	if id, _, err := h.databaseInstance(ctx, dir, state, databaseCopy(dir)); err == nil {
		t.Fatalf("a database over the size cap was read: %q", id)
	} else {
		t.Log("refused:", err)
	}
	if names := scratchNames(t, root); len(names) != 1 {
		t.Fatalf("an oversized database left files: %v", names)
	}

	// An unremovable leftover (a file where the directory belongs) is refused
	// loudly rather than followed or replaced.
	require(t, os.Remove(database))
	require(t, os.Rename(database+".real", database))
	require(t, os.WriteFile(scratch, []byte("x"), 0o600))
	if _, _, err := h.databaseInstance(ctx, dir, state, databaseCopy(dir)); err == nil {
		t.Fatal("a non-directory leftover was accepted")
	}
}

// The no-O_TMPFILE fallback creates its scratch name exclusively and without
// following a link. The service can plant something at that name between the
// unlink and the open; root must refuse and never write through it. A symbolic
// link is also stopped by O_NOFOLLOW; a hard link to a root-writable file is
// stopped only by O_EXCL. (With O_EXCL present, O_NOFOLLOW is redundant for a
// link: open(2) fails a create-exclusive open of any link with EEXIST.)
func TestLinuxMarkerFallbackRefusesSomethingPlantedAtTheScratchName(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		return // the native host exists only on Linux
	}
	for _, plant := range []struct {
		name string
		do   func(t *testing.T, decoy, scratch string)
	}{
		{"symbolic link", func(t *testing.T, decoy, scratch string) { require(t, os.Symlink(decoy, scratch)) }},
		{"hard link", func(t *testing.T, decoy, scratch string) { require(t, os.Link(decoy, scratch)) }},
	} {
		t.Run(plant.name, func(t *testing.T) {
			h, _ := linuxTestHost(t)
			root, _ := h.trustPolicy()
			dir := filepath.Join(root, "data")
			require(t, os.Mkdir(dir, 0o750))
			decoy := filepath.Join(root, "decoy")
			require(t, os.WriteFile(decoy, []byte("keep this root-writable file"), 0o640))
			before, err := os.Stat(decoy)
			require(t, err)
			h = seam(h, func(x *hostTuning) {
				x.afterScratchUnlink = func(scratch string) { plant.do(t, decoy, filepath.Join(dir, scratch)) }
			})
			d, err := os.Open(dir)
			require(t, err)
			defer d.Close()
			if err := h.writeMarkerViaTemp(d, "0123456789abcdef0123456789abcdef"); err == nil {
				t.Fatal("something planted at the scratch name was accepted")
			}
			after, statErr := os.Stat(decoy)
			got, readErr := os.ReadFile(decoy)
			if statErr != nil || readErr != nil || string(got) != "keep this root-writable file" || after.Mode() != before.Mode() || !os.SameFile(before, after) {
				t.Fatalf("the decoy was written through it: %q %v %v", got, statErr, readErr)
			}
			state, err := h.inspect(dir)
			require(t, err)
			if _, err := h.readDataMarker(dir, state); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a marker was published", err)
			}
		})
	}
}

func TestLinuxRuntimeDirectory(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		return // the native host exists only on Linux
	}
	h, own := linuxTestHost(t)
	service := owner{own.uid, own.gid}
	root, trustedUID := h.trustPolicy()
	dir := h.tuning().runtimeDir
	describe := func() runtimeState {
		t.Helper()
		rs, err := h.runtimeDirState()
		require(t, err)
		return rs
	}
	if _, err := h.runtimeDirState(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a missing directory was not reported as missing", err)
	}

	t.Run("created private to the service account, and left alone once right", func(t *testing.T) {
		require(t, h.ensureRuntimeDir(service))
		rs := describe()
		if v, why := judgeRuntime(rs, service, trustedUID); v != runtimeIntact {
			t.Fatalf("created directory is not what EnsureRuntime accepts: %s %+v", why, rs.fileState)
		}
		before, _ := os.Stat(dir)
		require(t, h.ensureRuntimeDir(service))
		if after, _ := os.Stat(dir); !os.SameFile(before, after) {
			t.Fatal("a correct directory was replaced")
		}
	})
	t.Run("a wrong mode of the service's own directory is set right", func(t *testing.T) {
		require(t, os.Chmod(dir, 0o755))
		require(t, h.ensureRuntimeDir(service))
		if rs := describe(); chmodBits(rs.mode) != 0o700 {
			t.Fatalf("mode not repaired: %+v", rs.fileState)
		}
	})
	t.Run("a link at the name is refused and not followed", func(t *testing.T) {
		require(t, os.Remove(dir))
		target := filepath.Join(root, "elsewhere")
		require(t, os.Mkdir(target, 0o755))
		require(t, os.Symlink(target, dir))
		err := h.ensureRuntimeDir(service)
		if err == nil || !strings.Contains(err.Error(), "rm -r") || !strings.Contains(err.Error(), "will not delete") {
			t.Fatalf("a link was accepted: %v", err)
		}
		if st, _ := os.Stat(target); st.Mode().Perm() != 0o755 {
			t.Fatal("the link target was changed")
		}
		if rs := describe(); rs.mode.IsDir() {
			t.Fatalf("status describes a link as a directory: %+v", rs.fileState)
		}
		if note, err := h.removeRuntimeDir(service); err != nil || note == "" {
			t.Fatalf("a link was removed or not reported: %q %v", note, err)
		}
		if _, err := os.Lstat(dir); err != nil {
			t.Fatal("removal took the link away")
		}
		require(t, os.Remove(dir))
	})
	t.Run("a file at the name is refused", func(t *testing.T) {
		require(t, os.WriteFile(dir, []byte("x"), 0o600))
		if err := h.ensureRuntimeDir(service); err == nil {
			t.Fatal("a file was accepted")
		}
		require(t, os.Remove(dir))
	})
	t.Run("a directory of another user is refused and never removed", func(t *testing.T) {
		if os.Geteuid() != 0 {
			// Only root can create a directory owned by someone else; the
			// refusal itself is judged by judgeRuntime, covered below.
			return
		}
		require(t, os.Mkdir(dir, 0o700))
		require(t, os.Chown(dir, 4242, 4242))
		require(t, os.WriteFile(filepath.Join(dir, "token"), []byte("theirs"), 0o600))
		if err := h.ensureRuntimeDir(service); err == nil || !strings.Contains(err.Error(), "uid 4242") {
			t.Fatalf("a foreign directory was accepted: %v", err)
		}
		if note, err := h.removeRuntimeDir(service); err != nil || note == "" {
			t.Fatalf("a foreign directory was removed or not reported: %q %v", note, err)
		}
		if b, err := os.ReadFile(filepath.Join(dir, "token")); err != nil || string(b) != "theirs" {
			t.Fatal("their file was touched")
		}
		require(t, os.RemoveAll(dir))
	})
	t.Run("removal unlinks what is inside without following it", func(t *testing.T) {
		require(t, h.ensureRuntimeDir(service))
		decoy := filepath.Join(root, "decoy")
		require(t, os.WriteFile(decoy, []byte("keep"), 0o600))
		require(t, os.WriteFile(filepath.Join(dir, "token"), []byte("t"), 0o600))
		require(t, os.Symlink(decoy, filepath.Join(dir, "helper-result.json")))
		if note, err := h.removeRuntimeDir(service); err != nil || note != "" {
			t.Fatalf("removal failed: %q %v", note, err)
		}
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("directory left", err)
		}
		if b, _ := os.ReadFile(decoy); string(b) != "keep" {
			t.Fatal("a link inside was followed")
		}
		if note, err := h.removeRuntimeDir(service); err != nil || note != "" {
			t.Fatalf("removing a missing directory is not a no-op: %q %v", note, err)
		}
	})
	t.Run("a subdirectory inside is left, and said", func(t *testing.T) {
		require(t, h.ensureRuntimeDir(service))
		require(t, os.Mkdir(filepath.Join(dir, "sub"), 0o700))
		note, err := h.removeRuntimeDir(service)
		if err != nil || !strings.Contains(note, "sub") {
			t.Fatalf("not reported: %q %v", note, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "sub")); err != nil {
			t.Fatal("a subdirectory was removed")
		}
	})
}

// The production host puts the directory in /dev/shm and demands memory-backed
// storage, as updates.EnsureRuntime does.
func TestLinuxRuntimeDirectoryOnTmpfs(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		return // the native host exists only on Linux
	}
	if prod := newHost().tuning(); prod.runtimeDir != "/dev/shm/vernimp-update" || !prod.memoryOnly {
		t.Fatalf("production host does not use the runtime directory EnsureRuntime checks: %+v", prod)
	}
	for _, c := range []struct {
		fsType int64
		want   bool
	}{{0x01021994, true}, {0x858458f6, true}, {0xef53, false}, {0x794c7630, false}} {
		if memoryBacked(c.fsType) != c.want {
			t.Fatalf("filesystem type %#x: memoryBacked = %v", c.fsType, !c.want)
		}
	}
	h, own := linuxTestHost(t)
	scratch, err := os.MkdirTemp("/dev/shm", "vernimp-installer-test-")
	require(t, err)
	defer os.RemoveAll(scratch)
	shm := filepath.Join(scratch, "vernimp-update")
	h = seam(h, func(x *hostTuning) { x.runtimeDir, x.memoryOnly = shm, true })
	require(t, h.ensureRuntimeDir(owner{own.uid, own.gid}))
	rs, err := h.runtimeDirState()
	require(t, err)
	if !rs.memory {
		t.Fatal("/dev/shm is not reported as memory-backed")
	}
}
