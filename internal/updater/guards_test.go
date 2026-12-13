package updater

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// The hostile entries of these tests all hold a *valid* canonical request, so a
// reader that lost one of its guards would accept them. An entry that holds
// garbage proves nothing: the parser refuses garbage anyway.

func validRequest(t *testing.T) []byte {
	t.Helper()
	scratch := t.TempDir()
	must(t, updates.Queue(scratch, "", updates.Request{ID: "update_valid", Action: "install", Version: "1.2.3", ReleaseID: 1}))
	b, err := os.ReadFile(filepath.Join(scratch, updates.RequestFile))
	must(t, err)
	return b
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700))
	return dir
}

// spareFile is a valid request in a place of its own, mode 0600, one link.
func spareFile(t *testing.T) string {
	t.Helper()
	spare := filepath.Join(t.TempDir(), "valid")
	must(t, os.WriteFile(spare, validRequest(t), 0o600))
	return spare
}

func TestReaderAcceptsAValidRegularRequest(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	dir := privateDir(t)
	must(t, os.Rename(spareFile(t), filepath.Join(dir, updates.RequestFile)))
	r, err := consume(dir, os.Getuid())
	if err != nil || r == nil || r.ID != "update_valid" {
		t.Fatalf("a regular, private, single-link request was refused: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, updates.RequestFile)); !os.IsNotExist(err) {
		t.Fatal("the request was not consumed")
	}
	if r, err := consume(dir, os.Getuid()); r != nil || err != nil {
		t.Fatalf("an empty inbox returned %v, %v", r, err)
	}
}

func TestReaderRefusesEntriesThatHoldAValidRequest(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	me := os.Getuid()
	for name, tc := range map[string]struct {
		place           func(t *testing.T, p, spare string)
		dirUID, fileUID int
		keep            bool // the entry stays: nothing is unlinked in a directory that is not trusted
	}{
		"a symlink to a valid request": {func(t *testing.T, p, spare string) { must(t, os.Symlink(spare, p)) }, me, me, false},
		"a second hard link":           {func(t *testing.T, p, spare string) { must(t, os.Link(spare, p)) }, me, me, false},
		"a file of another owner":      {func(t *testing.T, p, spare string) { must(t, os.Rename(spare, p)) }, me, me + 1, false},
		"a group readable file": {func(t *testing.T, p, spare string) {
			must(t, os.Rename(spare, p))
			must(t, os.Chmod(p, 0o640))
		}, me, me, false},
		"a file that others can write": {func(t *testing.T, p, spare string) {
			must(t, os.Rename(spare, p))
			must(t, os.Chmod(p, 0o602))
		}, me, me, false},
		"a directory of another owner": {func(t *testing.T, p, spare string) { must(t, os.Rename(spare, p)) }, me + 1, me, true},
		"a named pipe":                 {func(t *testing.T, p, spare string) { must(t, exec.Command("mkfifo", "-m", "600", p).Run()) }, me, me, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := privateDir(t)
			spare := spareFile(t)
			before, _ := os.ReadFile(spare)
			tc.place(t, filepath.Join(dir, updates.RequestFile), spare)
			if b, err := readOwnedBy(dir, updates.RequestFile, tc.dirUID, tc.fileUID, updates.MaxRequest, true); err == nil {
				t.Fatalf("accepted %q", b)
			}
			if _, err := os.Lstat(filepath.Join(dir, updates.RequestFile)); os.IsNotExist(err) == tc.keep {
				t.Fatalf("entry removed: %t, want %t (%v)", os.IsNotExist(err), !tc.keep, err)
			}
			if after, err := os.ReadFile(spare); err == nil && !bytes.Equal(before, after) {
				t.Fatal("the file a link pointed to changed")
			}
		})
	}
}

func TestReaderRefusesALinkedOrOpenDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	real := privateDir(t)
	must(t, os.Rename(spareFile(t), filepath.Join(real, updates.RequestFile)))
	link := filepath.Join(t.TempDir(), "inbox")
	must(t, os.Symlink(real, link))
	if r, err := consume(link, os.Getuid()); err == nil || r != nil {
		t.Fatal("followed a symlink as the inbox")
	}
	if _, err := os.Lstat(filepath.Join(real, updates.RequestFile)); err != nil {
		t.Fatal("the request behind the linked inbox was touched")
	}
	open := t.TempDir()
	must(t, os.Chmod(open, 0o750))
	must(t, os.Rename(filepath.Join(real, updates.RequestFile), filepath.Join(open, updates.RequestFile)))
	if r, err := consume(open, os.Getuid()); err == nil || r != nil {
		t.Fatal("read an inbox that the group can enter")
	}
}

func TestTokenIsReadOnceFromTheRuntimeDirectoryAndOnlyThere(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	dir := privateDir(t)
	p := filepath.Join(dir, updates.TokenFile)
	must(t, os.WriteFile(p, []byte("github_pat_example"), 0o600))
	b, err := readOwned(dir, updates.TokenFile, os.Getuid(), 1024, true)
	if err != nil || string(b) != "github_pat_example" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatal("the token stayed in the runtime directory after it was read")
	}
	if _, err := readOwned(dir, updates.TokenFile, os.Getuid(), 1024, true); err == nil {
		t.Fatal("read the token twice")
	}
	must(t, os.WriteFile(p, bytes.Repeat([]byte("a"), 2048), 0o600))
	if _, err := readOwned(dir, updates.TokenFile, os.Getuid(), 1024, true); err == nil {
		t.Fatal("read an oversize token file")
	}
}
