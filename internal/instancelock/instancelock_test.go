package instancelock

import (
	"errors"
	"os"
	"path/filepath"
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
