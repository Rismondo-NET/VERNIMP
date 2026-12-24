package installer

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func databaseCopy(dir string) string { return filepath.Join(filepath.Dir(dir), databaseScratch) }

// databaseCopier is the native host's copy step, which the tests reach without
// the platform-specific type (this file is compiled on every platform).
type databaseCopier interface {
	copyDatabase(scratch string, src *os.File) (string, error)
	remove(name string, tree bool) error
}

// The private copy of the database exists for the time SQLite reads it, next to
// the data directory. It holds the whole database, so it is a 0600 file in a 0700
// directory that no other local user can enter. The modes are checked on the copy
// itself, right after it is made.
func TestLinuxDatabaseCopyIsAPrivateFileInAPrivateDirectory(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		return // the native host exists only on Linux
	}
	h, _ := linuxTestHost(t)
	root, _ := h.trustPolicy()
	lh, ok := h.(databaseCopier)
	if !ok {
		t.Fatalf("the native host is a %T", h)
	}
	source := filepath.Join(root, "source")
	payload := bytes.Repeat([]byte("database bytes "), 100)
	require(t, os.WriteFile(source, payload, 0o644))
	src, err := os.Open(source)
	require(t, err)
	defer src.Close()
	scratch := filepath.Join(root, databaseScratch)

	copied, err := lh.copyDatabase(scratch, src)
	require(t, err)
	if copied != filepath.Join(scratch, dbName) {
		t.Fatalf("the copy is at %q", copied)
	}
	dir, err := os.Stat(scratch)
	require(t, err)
	if dir.Mode().Perm() != 0o700 || !dir.IsDir() {
		t.Fatalf("the directory of the copy is %v, want drwx------", dir.Mode())
	}
	file, err := os.Lstat(copied)
	require(t, err)
	if file.Mode().Perm() != 0o600 || !file.Mode().IsRegular() {
		t.Fatalf("the copy is %v, want -rw-------", file.Mode())
	}
	if got, err := os.ReadFile(copied); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("the copy is not the bytes of the descriptor: %v", err)
	}
	require(t, lh.remove(scratch, true))
}

// The size cap is checked twice. Before anything is copied, from the descriptor:
// root must not write a gigabyte next to the data directory for a file it can
// already see is too large. And after the copy, because the service can grow the
// file between the check and the copy: the truncated first gigabyte of such a
// file would otherwise be read as if it were the database.
func TestLinuxDatabaseInstanceSizeCapIsCheckedBeforeAndAfterTheCopy(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		return // the native host exists only on Linux
	}
	ctx := context.Background()
	setup := func(t *testing.T) (platformHost, string, fileState, string) {
		h, _ := linuxTestHost(t)
		root, _ := h.trustPolicy()
		dir := filepath.Join(root, "data")
		require(t, os.Mkdir(dir, 0o700))
		database := filepath.Join(dir, dbName)
		makeInstanceDatabase(t, database, "inst_aaaaaaaa")
		state, err := h.inspect(dir)
		require(t, err)
		return h, dir, state, root
	}
	grow := func(t *testing.T, database string) {
		f, err := os.OpenFile(database, os.O_WRONLY, 0o600)
		require(t, err)
		require(t, f.Truncate(maxDatabaseCopy+1))
		require(t, f.Close())
	}

	t.Run("a file that is too large is refused before any copy is made", func(t *testing.T) {
		h, dir, state, root := setup(t)
		grow(t, filepath.Join(dir, dbName))
		var started bool
		h = seam(h, func(x *hostTuning) { x.afterDatabaseOpen = func(string) { started = true } })
		if id, _, err := h.databaseInstance(ctx, dir, state, databaseCopy(dir)); err == nil {
			t.Fatalf("a database over the cap was read: %q", id)
		} else if !strings.Contains(err.Error(), "limit") {
			t.Fatalf("refused for another reason: %v", err)
		}
		if started {
			t.Fatal("the check passed the file on to the copy")
		}
		if names := scratchNames(t, root); len(names) != 1 {
			t.Fatalf("files next to the data directory: %v", names)
		}
	})

	t.Run("a file that grows after the check is refused after the copy", func(t *testing.T) {
		h, dir, state, root := setup(t)
		database := filepath.Join(dir, dbName)
		h = seam(h, func(x *hostTuning) { x.afterDatabaseOpen = func(string) { grow(t, database) } })
		if id, _, err := h.databaseInstance(ctx, dir, state, databaseCopy(dir)); err == nil {
			t.Fatalf("a database that grew past the cap was read as its first gigabyte: %q", id)
		} else if !strings.Contains(err.Error(), "limit") {
			t.Fatalf("refused for another reason: %v", err)
		}
		if names := scratchNames(t, root); len(names) != 1 {
			t.Fatalf("the oversized copy was left behind: %v", names)
		}
	})
}
