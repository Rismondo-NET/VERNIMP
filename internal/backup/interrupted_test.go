package backup

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestPublishNeverReplaces(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	from, to := filepath.Join(dir, "staged"), filepath.Join(dir, "vernimp.db")
	must(t, errors.Join(os.WriteFile(from, []byte("new"), 0o600), os.WriteFile(to, []byte("old"), 0o600)))
	if err := publish(from, to); !errors.Is(err, os.ErrExist) {
		t.Errorf("an existing file: %v", err)
	}
	if data, err := os.ReadFile(to); err != nil || string(data) != "old" {
		t.Errorf("the existing file holds %q, %v", data, err)
	}
	must(t, errors.Join(os.Remove(to), publish(from, to)))
	if _, err := os.Lstat(from); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the staged name is still there: %v", err)
	}
}

// Only the folders of a restore of this database are leftovers.
func TestOnlyFoldersOfARestoreAreRemoved(t *testing.T) {
	t.Parallel()
	dir, outside := t.TempDir(), t.TempDir()
	database := filepath.Join(dir, "vernimp.db")
	kept := []string{"vernimp.db", ".vernimp-restore-", ".vernimp-restore-7", ".vernimp-restore-vernimp.db-", ".vernimp-restore-vernimp.db-old", ".vernimp-restore-other.db-7"}
	must(t, os.WriteFile(database, []byte("x"), 0o600))
	for _, name := range kept[1:] {
		must(t, os.Mkdir(filepath.Join(dir, name), 0o700))
	}
	must(t, os.WriteFile(filepath.Join(dir, ".vernimp-restore-vernimp.db-8"), nil, 0o600))
	kept = append(kept, ".vernimp-restore-vernimp.db-8")
	must(t, os.WriteFile(filepath.Join(outside, "kept"), nil, 0o600))
	left := filepath.Join(dir, ".vernimp-restore-vernimp.db-7")
	must(t, errors.Join(os.Mkdir(left, 0o700), os.WriteFile(filepath.Join(left, databaseName), []byte("copy"), 0o600)))
	if runtime.GOOS != "windows" { // an ordinary account cannot make these there
		must(t, errors.Join(os.Symlink(outside, filepath.Join(dir, ".vernimp-restore-vernimp.db-9")), os.Symlink(outside, filepath.Join(left, "link"))))
		kept = append(kept, ".vernimp-restore-vernimp.db-9")
	}
	must(t, AfterInterruptedRestore(database))
	entries, err := os.ReadDir(dir)
	must(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(kept)
	if !slices.Equal(names, kept) {
		t.Errorf("there are %q, wanted %q", names, kept)
	}
	if _, err := os.Stat(filepath.Join(outside, "kept")); err != nil {
		t.Errorf("a link was followed: %v", err)
	}
}
