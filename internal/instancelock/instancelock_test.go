package instancelock

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSecondInstanceIsRefusedWithAClearMessage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vernimp.db.lock")
	first, err := Acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Acquire(path)
	if err == nil {
		second.Release()
		t.Fatal("two holders of the same lock")
	}
	if !errors.Is(err, ErrHeld) || !strings.Contains(err.Error(), "already using this database") || !strings.Contains(err.Error(), path) {
		t.Errorf("message: %v", err)
	}
	if err := first.Release(); err != nil {
		t.Fatal(err)
	}
	third, err := Acquire(path)
	if err != nil {
		t.Fatalf("after the release: %v", err)
	}
	third.Release()
}

// A process that dies leaves its lock file behind with its process id in it;
// that must not keep anyone out, whatever the file holds.
func TestLeftoverFileOfACrashedProcessDoesNotBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vernimp.db.lock")
	if err := os.WriteFile(path, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Acquire(path)
	if err != nil {
		t.Fatalf("a stale file blocked the start: %v", err)
	}
	// The abrupt end of a process closes its handles without any cleanup: the
	// operating system drops the lock. Closing the descriptor models that.
	if err := l.f.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Acquire(path)
	if err != nil {
		t.Fatalf("the lock outlived its holder: %v", err)
	}
	again.Release()
}

func TestReleaseOfNothingIsHarmless(t *testing.T) {
	var l *Lock
	if err := l.Release(); err != nil {
		t.Error(err)
	}
	if err := (&Lock{}).Release(); err != nil {
		t.Error(err)
	}
}

// The service user can put any name into the directory, and init or audit
// accept-head take the lock as root. Nothing outside may be opened, emptied or
// written.
func TestTheLockIsOnlyTakenOnAPlainFile(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "passwd")
	kinds := map[string]func(string) error{
		"a second name": func(path string) error { return os.Link(outside, path) },
		"a directory":   func(path string) error { return os.Mkdir(path, 0o700) },
	}
	if runtime.GOOS != "windows" { // an ordinary account cannot make these there
		kinds["a link"] = func(path string) error { return os.Symlink(outside, path) }
		kinds["a link to nothing"] = func(path string) error { return os.Symlink(outside+".new", path) }
		kinds["a pipe"] = func(path string) error { return exec.CommandContext(t.Context(), "mkfifo", path).Run() }
	}
	for kind, make := range kinds {
		if err := os.WriteFile(outside, []byte("root's own file"), 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "vernimp.db.lock")
		if err := make(path); err != nil {
			t.Fatal(err)
		}
		if l, err := Acquire(path); err == nil {
			l.Release()
			t.Errorf("%s was taken as the lock", kind)
		}
		for _, flag := range []int{os.O_RDONLY, os.O_RDWR, os.O_APPEND | os.O_CREATE | os.O_WRONLY} {
			if f, err := OpenPlain(path, flag, 0o600); err == nil {
				f.Close()
				t.Errorf("%s was opened with %#x", kind, flag)
			}
		}
		if data, err := os.ReadFile(outside); err != nil || string(data) != "root's own file" {
			t.Errorf("%s: the file elsewhere holds %q, %v", kind, data, err)
		}
		if _, err := os.Lstat(outside + ".new"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a file was created elsewhere: %v", kind, err)
		}
	}
}
