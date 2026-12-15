package backup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBackupHookAvailability(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	hook := filepath.Join(dir, "backup-hook.sh")
	if hookAvailable(hook) || hookAvailable(dir) {
		t.Fatal("an absent hook or directory reports the backup hook as available")
	}
	if err := os.WriteFile(hook, []byte("#!/bin/sh\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !hookAvailable(hook) {
		t.Fatal("a shipped hook file was not reported")
	}
}
