package updater

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeTiming(t *testing.T, dir, body string, mode os.FileMode) {
	t.Helper()
	must(t, os.WriteFile(filepath.Join(dir, timingName), []byte(body), mode))
	must(t, os.Chmod(filepath.Join(dir, timingName), mode))
}

func TestTimingDefaultsApplyWithoutAFile(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	asRoot(t)
	got, err := loadTiming(t.TempDir())
	if err != nil || got != DefaultTiming() {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestTimingFileOverridesOnlyWhatItNames(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	asRoot(t)
	dir := t.TempDir()
	writeTiming(t, dir, `{"readySeconds": 600, "rollbackReadySeconds": 900}`, 0o640)
	got, err := loadTiming(dir)
	d := DefaultTiming()
	if err != nil || got.Ready != 10*time.Minute || got.RollbackReady != 15*time.Minute || got.Drain != d.Drain || got.Backup != d.Backup || got.Restore != d.Restore {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestTimingFileRefusesWhatIsUnsafeOrOutOfBounds(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	asRoot(t)
	for name, tc := range map[string]struct {
		body string
		mode os.FileMode
		want string
	}{
		"group writable":       {`{}`, 0o660, "unsafe"},
		"world writable":       {`{}`, 0o602, "unsafe"},
		"unknown field":        {`{"readySecs": 100}`, 0o640, "invalid"},
		"not json":             {`ready=100`, 0o640, "invalid"},
		"too short":            {`{"readySeconds": 5}`, 0o640, "outside"},
		"too long":             {`{"backupSeconds": 99999999}`, 0o640, "outside"},
		"negative":             {`{"drainSeconds": -1}`, 0o640, "outside"},
		"rollback below ready": {`{"readySeconds": 900, "rollbackReadySeconds": 60}`, 0o640, "must not be shorter"},
		"too large a file":     {`{"readySeconds": 100}` + strings.Repeat(" ", 5000), 0o640, "unsafe"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeTiming(t, dir, tc.body, tc.mode)
			if _, err := loadTiming(dir); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
	t.Run("a symlink", func(t *testing.T) {
		dir := t.TempDir()
		other := filepath.Join(t.TempDir(), "elsewhere")
		must(t, os.WriteFile(other, []byte(`{}`), 0o640))
		must(t, os.Symlink(other, filepath.Join(dir, timingName)))
		if _, err := loadTiming(dir); err == nil {
			t.Fatal("followed a link")
		}
	})
	t.Run("another owner", func(t *testing.T) {
		old := trustedOwner
		trustedOwner = uint32(os.Getuid()) + 1
		defer func() { trustedOwner = old }()
		dir := t.TempDir()
		writeTiming(t, dir, `{}`, 0o640)
		if _, err := loadTiming(dir); err == nil {
			t.Fatal("accepted a file of the wrong owner")
		}
	})
}

// The timing file that is judged is the one that was opened, not one that takes
// its name afterwards.
func TestTimingFileIsJudgedAsOpened(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	asRoot(t)
	dir := t.TempDir()
	writeTiming(t, dir, `{"readySeconds": 600}`, 0o666)
	other := t.TempDir()
	writeTiming(t, other, `{"readySeconds": 600}`, 0o640)
	old := timingOpened
	t.Cleanup(func() { timingOpened = old })
	timingOpened = func(name string) { must(t, os.Rename(filepath.Join(other, timingName), name)) }
	if _, err := loadTiming(dir); err == nil || !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("a writable timing file was accepted on the looks of another: %v", err)
	}
}
