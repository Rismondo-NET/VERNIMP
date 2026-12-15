package updates

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// onMemory asks the host's own stat whether dir is on tmpfs or ramfs.
func onMemory(t *testing.T, dir string) bool {
	t.Helper()
	out, err := exec.Command("stat", "-f", "-c", "%T", dir).Output()
	if err != nil {
		t.Fatal(err)
	}
	kind := strings.TrimSpace(string(out))
	return kind == "tmpfs" || kind == "ramfs"
}

func TestRuntimeDirectoryMustBeOwnPrivateAndInMemory(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		return // the runtime directory is a Linux host feature; it runs on Linux (CI and WSL)
	}
	base, err := os.MkdirTemp("/dev/shm", "vernimp-test-")
	if err != nil {
		t.Fatalf("/dev/shm must be writable on a supported host: %v", err)
	}
	defer os.RemoveAll(base)
	good := filepath.Join(base, "run")
	if err := EnsureRuntime(good); err != nil {
		t.Fatalf("a fresh runtime directory on tmpfs: %v", err)
	}
	if err := EnsureRuntime(good); err != nil {
		t.Fatalf("not idempotent: %v", err)
	}
	for name, mutate := range map[string]func(string){
		"readable by others": func(d string) { must(t, os.Chmod(d, 0o750)) },
		"writable by others": func(d string) { must(t, os.Chmod(d, 0o702)) },
	} {
		t.Run(name, func(t *testing.T) {
			d := filepath.Join(base, "bad-"+strings.ReplaceAll(name, " ", "-"))
			must(t, os.Mkdir(d, 0o700))
			mutate(d)
			if EnsureRuntime(d) == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("a symlink", func(t *testing.T) {
		target := filepath.Join(base, "target")
		must(t, os.Mkdir(target, 0o700))
		link := filepath.Join(base, "link")
		must(t, os.Symlink(target, link))
		if EnsureRuntime(link) == nil {
			t.Fatal("followed a link")
		}
	})
	t.Run("a regular file", func(t *testing.T) {
		f := filepath.Join(base, "file")
		must(t, os.WriteFile(f, nil, 0o600))
		if EnsureRuntime(f) == nil {
			t.Fatal("accepted a file")
		}
	})
	t.Run("persistent storage", func(t *testing.T) {
		// A directory that passes every other check (own, mode 0700), so that the
		// storage is the only thing the answer can follow. Without the chmod the
		// mode check refuses it first and the tmpfs check is never reached.
		disk := t.TempDir()
		must(t, os.Chmod(disk, 0o700))
		// On a host whose temporary directory is itself tmpfs the same call
		// must succeed; either way the answer follows the storage.
		if err := EnsureRuntime(disk); onMemory(t, disk) == (err != nil) {
			t.Fatalf("storage in memory %t, EnsureRuntime error %v", onMemory(t, disk), err)
		}
	})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
