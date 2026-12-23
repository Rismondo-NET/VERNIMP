package app

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func makePipe(t *testing.T, path string) error {
	return exec.CommandContext(t.Context(), "mkfifo", "-m", "600", path).Run()
}

// The service user owns the directory of the database and can put any name
// into it. Root commands must not change a file elsewhere because of that.
func TestRootChangesOnlyTheFilesOfTheService(t *testing.T) {
	t.Parallel()
	dir, outside := t.TempDir(), t.TempDir()
	database := filepath.Join(dir, "vernimp.db")
	for _, name := range []string{database, database + "-wal", filepath.Join(outside, "shadow"), filepath.Join(outside, "passwd")} {
		splitCheck(t, os.WriteFile(name, []byte("x"), 0o644))
	}
	splitCheck(t, os.Link(filepath.Join(outside, "shadow"), database+"-journal"))
	if runtime.GOOS != "windows" { // an ordinary account cannot make these there
		splitCheck(t, os.Symlink(filepath.Join(outside, "passwd"), database+"-shm"))
		splitCheck(t, makePipe(t, database+".pipe"))
	}
	var given []string
	err := handOver(database, &ownerIDs{996, 996}, func(f *os.File, _, _ int) error {
		given = append(given, filepath.Base(f.Name()))
		return nil
	})
	if !errors.Is(err, instancelock.ErrNotPlain) || !strings.Contains(err.Error(), "vernimp.db-journal") {
		t.Errorf("the second name of a file elsewhere is not reported: %v", err)
	}
	if got := strings.Join(given, " "); got != filepath.Base(dir)+" vernimp.db vernimp.db-wal" {
		t.Errorf("handed over: %s", got)
	}
	if runtime.GOOS == "windows" {
		return // file modes and the links above exist on the server's system only
	}
	_ = tighten(database)
	for name, want := range map[string]os.FileMode{database: 0o600, filepath.Join(outside, "shadow"): 0o644, filepath.Join(outside, "passwd"): 0o644} {
		info, err := os.Stat(name)
		splitCheck(t, err)
		if info.Mode().Perm() != want {
			t.Errorf("%s has the mode %o", name, info.Mode().Perm())
		}
	}
	// The name changes between the look into the directory and the opening.
	if _, err := instancelock.OpenPlain(database+"-shm", os.O_RDONLY, 0); !errors.Is(err, instancelock.ErrNotPlain) {
		t.Errorf("a link was opened: %v", err)
	}
}

// The record beside the database is read by commands of root. A link, a pipe
// without a writer or a huge file is no record.
func TestTheConsoleRecordIsReadWithoutTrust(t *testing.T) {
	t.Parallel()
	cfg := Config{Database: filepath.Join(t.TempDir(), "vernimp.db")}
	path := consoleRecordPath(cfg)
	good := filepath.Join(t.TempDir(), "elsewhere.json")
	splitCheck(t, os.WriteFile(good, []byte(`{"listen":"10.0.0.5:8443"}`), 0o600))
	kinds := map[string]func() error{
		"a second name": func() error { return os.Link(good, path) },
		"a directory":   func() error { return os.Mkdir(path, 0o700) },
		"a huge file":   func() error { return os.WriteFile(path, []byte(`{"listen":"`+strings.Repeat("1", 1<<17)+`"}`), 0o600) },
	}
	if runtime.GOOS != "windows" {
		kinds["a link"] = func() error { return os.Symlink(good, path) }
		kinds["a pipe"] = func() error { return makePipe(t, path) }
	}
	for name, prepare := range kinds {
		splitCheck(t, prepare())
		if record, err := readConsoleRecord(cfg); err == nil {
			t.Errorf("%s was read as a record: %.40v", name, record)
		}
		splitCheck(t, os.Remove(path))
	}
	splitCheck(t, os.WriteFile(path, []byte(`{"listen":"10.0.0.5:8443"}`), 0o600))
	if record, err := readConsoleRecord(cfg); err != nil || record.Listen != "10.0.0.5:8443" {
		t.Errorf("a record is not read: %+v %v", record, err)
	}
}

// The audit anchor is read and written by a command of root, and SQLite opens
// the database and its companions by name.
func TestRootOpensOnlyTheAnchorAndDatabaseOfTheService(t *testing.T) {
	t.Parallel()
	outside := filepath.Join(t.TempDir(), "passwd")
	line := "7 " + strings.Repeat("ab", 32) + " 1\n"
	kinds := map[string]func(string) error{
		"a second name": func(path string) error { return os.Link(outside, path) },
		"a directory":   func(path string) error { return os.Mkdir(path, 0o700) },
	}
	if runtime.GOOS != "windows" { // an ordinary account cannot make these there
		kinds["a link"] = func(path string) error { return os.Symlink(outside, path) }
		kinds["a link to nothing"] = func(path string) error { return os.Symlink(outside+".new", path) }
		kinds["a pipe"] = func(path string) error { return makePipe(t, path) }
	}
	for kind, prepare := range kinds {
		splitCheck(t, os.WriteFile(outside, []byte(line), 0o600))
		database := filepath.Join(t.TempDir(), "vernimp.db")
		a := &App{Config: Config{Database: database}, Cell: &tenancy.Cell{Keys: &keystore.Keystore{Clock: clock.NewFake(time.Unix(1_800_000_000, 0))}}}
		splitCheck(t, prepare(a.anchorPath()))
		if lines, err := a.anchorLines(); err == nil {
			t.Errorf("%s was read as the anchor: %q", kind, lines)
		}
		if err := a.appendAnchorLocked(audit.Head{Seq: 8, Hash: strings.Repeat("cd", 32)}); err == nil {
			t.Errorf("%s was written as the anchor", kind)
		}
		splitCheck(t, checkDatabaseNames(database)) // nothing there yet
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			splitCheck(t, prepare(database+suffix))
			if err := checkDatabaseNames(database); err == nil || !strings.Contains(err.Error(), database+suffix) {
				t.Errorf("%s in place of vernimp.db%s: %v", kind, suffix, err)
			}
			splitCheck(t, os.Remove(database+suffix))
		}
		if data, err := os.ReadFile(outside); err != nil || string(data) != line {
			t.Errorf("%s: the file elsewhere holds %q, %v", kind, data, err)
		}
		if _, err := os.Lstat(outside + ".new"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a file was created elsewhere: %v", kind, err)
		}
	}
}
