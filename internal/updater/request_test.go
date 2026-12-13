package updater

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func TestConsumeRefusesHostileEntriesAndRemovesRequest(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, updates.RequestFile)
	target := filepath.Join(t.TempDir(), "untouched")
	if err := os.WriteFile(target, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, makeEntry := range map[string]func() error{
		"symlink": func() error {
			if runtime.GOOS == "windows" {
				return exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", p, filepath.Dir(target)).Run()
			}
			return os.Symlink(target, p)
		},
		"hardlink": func() error { return os.Link(target, p) },
		"oversize": func() error { return os.WriteFile(p, []byte(strings.Repeat(" ", updates.MaxRequest+1)), 0600) },
	} {
		t.Run(name, func(t *testing.T) {
			if err := makeEntry(); err != nil {
				t.Fatal(err)
			}
			if r, err := consumePortable(dir); err == nil || r != nil {
				t.Fatal("accepted hostile entry")
			}
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("request still exists: %v", err)
			}
			if b, err := os.ReadFile(target); err != nil || string(b) != "outside" {
				t.Fatal("outside file changed")
			}
		})
	}
	if err := updates.Queue(dir, "", updates.Request{ID: "update_1", Action: "install", Version: "1.2.3", ReleaseID: 1}); err != nil {
		t.Fatal(err)
	}
	if r, err := consumePortable(dir); err != nil || r == nil || r.Action != "install" {
		t.Fatalf("could not consume regular request: %v", err)
	}
	if r, err := consumePortable(dir); err != nil || r != nil {
		t.Fatal("request was read again")
	}
}
