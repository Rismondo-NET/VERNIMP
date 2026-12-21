package instancelock

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func offlineSetPaths(t *testing.T) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	cells := []string{filepath.Join(dir, "z.db.lock"), filepath.Join(dir, "a.db.lock"), filepath.Join(dir, "m.db.lock")}
	return filepath.Join(dir, "platform.db.lock"), cells
}

func checkOfflineHeld(t *testing.T, path string) {
	t.Helper()
	l, err := Acquire(path)
	if l != nil {
		_ = l.Release()
	}
	if l != nil || !errors.Is(err, ErrHeld) {
		t.Fatal("server could acquire a held lock or encountered a different error")
	}
}

func checkOfflineFree(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		l, err := AcquireOffline(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Release(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAcquireOfflineSetOrder(t *testing.T) {
	platform, cells := offlineSetPaths(t)
	original := slices.Clone(cells)
	want := []string{platform, cells[1], cells[2], cells[0]}
	var created []string
	set, err := AcquireOfflineSet(platform, cells, func(f *os.File) error {
		created = append(created, f.Name())
		for _, path := range created {
			checkOfflineHeld(t, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer set.Release()
	if !slices.Equal(created, want) || !slices.Equal(cells, original) {
		t.Fatal("expected platform then sorted cells without mutating input")
	}
	for _, path := range want {
		checkOfflineHeld(t, path)
	}
	if again, err := AcquireOfflineSet(platform, cells, nil); again != nil || !errors.Is(err, ErrHeld) {
		_ = again.Release()
		t.Fatal("expected busy platform")
	}
	if set.Release() != nil || set.Release() != nil || (*LockSet)(nil).Release() != nil || (&LockSet{}).Release() != nil {
		t.Fatal("unexpected release error")
	}
	for _, path := range want {
		if data, err := os.ReadFile(path); err != nil || len(data) != 0 {
			t.Fatal("new lock removed or PID written")
		}
	}
	if err := os.WriteFile(cells[0], []byte("fixture stale PID\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	slices.Reverse(cells)
	second, err := AcquireOfflineSet(platform, cells, func(*os.File) error { return errors.New("ownership of existing lock changed") })
	if err != nil {
		t.Fatal(err)
	}
	defer second.Release()
	if len(second.locks) != len(want) {
		t.Fatal("incomplete second acquisition")
	}
	for i, path := range want {
		if second.locks[i].f.Name() != path {
			t.Fatal("order depended on cell input order")
		}
	}
	if err := second.Release(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(cells[2]); err != nil || string(data) != "fixture stale PID\n" {
		t.Fatal("offline acquisition changed existing content")
	}
}

func TestAcquireOfflineSetBusy(t *testing.T) {
	for _, index := range []int{0, 1, 2, 3} {
		platform, cells := offlineSetPaths(t)
		paths := []string{platform, cells[1], cells[2], cells[0]}
		t.Run(filepath.Base(paths[index]), func(t *testing.T) {
			held, err := Acquire(paths[index])
			if err != nil {
				t.Fatal(err)
			}
			defer held.Release()
			var visited []string
			set, err := AcquireOfflineSet(platform, cells, func(f *os.File) error {
				visited = append(visited, f.Name())
				return nil
			})
			if set != nil || !errors.Is(err, ErrHeld) || !slices.Equal(visited, paths[:index]) {
				_ = set.Release()
				t.Fatal("did not stop at busy member")
			}
			checkOfflineHeld(t, paths[index])
			checkOfflineFree(t, paths[:index]...)
			checkOfflineFree(t, paths[index+1:]...)
			if err := held.Release(); err != nil {
				t.Fatal(err)
			}
			all, err := AcquireOfflineSet(platform, cells, nil)
			if err != nil || all.Release() != nil {
				t.Fatal("failed set left a partial reservation")
			}
		})
	}
}

func TestAcquireOfflineSetOwnerFailure(t *testing.T) {
	platform, cells := offlineSetPaths(t)
	stop := errors.New("fixture owner refused")
	set, err := AcquireOfflineSet(platform, cells, func(f *os.File) error {
		if f.Name() == cells[2] {
			return stop
		}
		return nil
	})
	if set != nil || !errors.Is(err, stop) {
		_ = set.Release()
		t.Fatal("lost owner failure")
	}
	if _, err := os.Lstat(cells[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("continued beyond failed member")
	}
	// Failed ownership leaves the file in place. A later acquisition cannot
	// repair its permissions: own only runs for previously absent files.
	var created []string
	set, err = AcquireOfflineSet(platform, cells, func(f *os.File) error {
		created = append(created, f.Name())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Release(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(created, []string{cells[0]}) {
		t.Fatal("unexpected ownership callback on reacquisition")
	}
	checkOfflineFree(t, append([]string{platform}, cells...)...)
}

func TestAcquireOfflineSetReverseRelease(t *testing.T) {
	platform, cells := offlineSetPaths(t)
	set, err := AcquireOfflineSet(platform, cells, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Release()
	// Force two close errors, leaving a real lock between them and the platform
	// still held. Joined errors must be in reverse acquisition order.
	for _, i := range []int{1, 3} {
		if err := set.locks[i].f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	err = set.Release()
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok || len(joined.Unwrap()) != 2 {
		t.Fatal("expected both close failures")
	}
	for i, path := range []string{cells[0], cells[1]} {
		var pe *os.PathError
		if !errors.As(joined.Unwrap()[i], &pe) || pe.Path != path || !errors.Is(pe, os.ErrClosed) {
			t.Fatal("release did not report errors in reverse order")
		}
	}
	checkOfflineFree(t, platform, cells[2])
	if set.Release() != nil {
		t.Fatal("release retried failed closes")
	}
}

func TestAcquireOfflineSetPaths(t *testing.T) {
	platform, cells := offlineSetPaths(t)
	dir, sep := filepath.Dir(platform), string(filepath.Separator)
	bad := []string{"", "relative.lock", " " + cells[0], cells[0] + " ", cells[0] + sep, dir + sep + "." + sep + "a.lock",
		dir + sep + "child" + sep + ".." + sep + "a.lock", dir + sep + sep + "a.lock", dir + sep + ".lock", dir + sep + "no-extension",
		dir + sep + "bad\x00.lock", dir + sep + "bad\n.lock", dir + sep + "bad\xff.lock", dir + sep + "bad:stream.lock", dir + sep + " space.lock",
		platform, strings.ToUpper(strings.TrimSuffix(platform, ".lock")) + ".lock", cells[1], filepath.Join(dir, "A.db.lock"),
		filepath.Join(dir, "missing", "cell.db.lock"), filepath.Join(dir, "folder.lock")}
	if err := os.Mkdir(bad[len(bad)-1], 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		bad = append(bad, `\\?\`+cells[0], `\\.\C:\example.lock`, `\\fixture\share\cell.lock`,
			filepath.Join(dir, "NUL.lock"), filepath.Join(dir, "com1.db.lock"), filepath.Join(dir, "aux .db.lock"))
	}
	refuse := func(index int, p string, c []string) {
		called := false
		t.Helper()
		set, err := AcquireOfflineSet(p, c, func(*os.File) error { called = true; return nil })
		if set != nil || !errors.Is(err, errOfflineSet) || called {
			_ = set.Release()
			t.Fatalf("invalid case %d: set=%t rejected=%t owner=%t", index, set != nil, errors.Is(err, errOfflineSet), called)
		}
	}
	refuse(-2, platform, nil)
	refuse(-1, "", cells)
	for i, path := range bad {
		refuse(i, platform, []string{cells[1], path})
	}
	if _, err := os.Lstat(platform); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid input created platform lock")
	}
}

func TestAcquireOfflineSetRechecksHeldPaths(t *testing.T) {
	platform, cells := offlineSetPaths(t)
	alias := filepath.Join(filepath.Dir(platform), "alias.lock")
	linked := false
	set, err := AcquireOfflineSet(platform, cells, func(f *os.File) error {
		if f.Name() == cells[0] { // last cell, after platform was checked
			if err := os.Link(platform, alias); err != nil {
				return err
			}
			linked = true
		}
		return nil
	})
	if !linked || set != nil || !errors.Is(err, errOfflineSet) {
		_ = set.Release()
		t.Fatal("expected late alias to invalidate the complete set")
	}
	checkOfflineFree(t, append([]string{platform, alias}, cells...)...)
}

func offlineLinkedDirs(t *testing.T, dir string) (string, string) {
	t.Helper()
	realDir, aliasDir := filepath.Join(dir, "real"), filepath.Join(dir, "alias")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd", "/d", "/c", "mklink", "/J", "alias", "real")
		cmd.Dir = dir
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Symlink(realDir, aliasDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(realDir, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	return realDir, aliasDir
}

func TestAcquireOfflineSetLinks(t *testing.T) {
	platform, cells := offlineSetPaths(t)
	_, aliasDir := offlineLinkedDirs(t, filepath.Dir(platform))
	set, err := AcquireOfflineSet(platform, []string{filepath.Join(aliasDir, "nested", "cell.db.lock")}, nil)
	if set != nil || !errors.Is(err, errOfflineSet) {
		_ = set.Release()
		t.Fatal("accepted linked ancestor")
	}
	if err := os.WriteFile(cells[0], []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(cells[0], cells[1]); err != nil {
		t.Fatal(err)
	}
	for _, paths := range [][]string{{cells[0]}, cells} {
		set, err = AcquireOfflineSet(platform, paths, nil)
		if set != nil || !errors.Is(err, errOfflineSet) || errors.Is(err, ErrHeld) {
			_ = set.Release()
			t.Fatal("ambiguous hard link not distinguished from contention")
		}
		checkOfflineFree(t, platform, cells[0], cells[1], cells[2])
	}
}

func TestOfflineFileMatches(t *testing.T) {
	realDir, aliasDir := offlineLinkedDirs(t, t.TempDir())
	dir := filepath.Join(realDir, "nested")
	t.Chdir(dir)
	path := filepath.Join(dir, "cell.db")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	anchor := filepath.Join(dir, "anchor")
	other, err := os.Create(anchor)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if !OfflineFileMatches(path, f) || !OfflineFileMatches(anchor, other) {
		t.Fatal("expected open database and anchor to match")
	}
	sep := string(filepath.Separator)
	for _, bad := range []string{"cell.db", dir + sep + "." + sep + "cell.db", filepath.Join(aliasDir, "nested", "cell.db"), anchor} {
		if OfflineFileMatches(bad, f) {
			t.Fatal("accepted relative, unclean, linked or mismatched name")
		}
	}
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if OfflineFileMatches(dir, d) || OfflineFileMatches(path, nil) {
		t.Fatal("accepted directory or nil handle")
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	if OfflineFileMatches(anchor, other) {
		t.Fatal("accepted closed handle")
	}
	if err := os.Link(path, filepath.Join(dir, "alias.db")); err != nil {
		t.Fatal(err)
	}
	if OfflineFileMatches(path, f) {
		t.Fatal("accepted extra hard link")
	}
	if _, err := f.Stat(); err != nil {
		t.Fatal("check closed the caller's handle")
	}
}

func TestLockMatchesOffline(t *testing.T) {
	realDir, aliasDir := offlineLinkedDirs(t, t.TempDir())
	dir := filepath.Join(realDir, "nested")
	path := filepath.Join(dir, "cell.db.lock")
	held, err := AcquireOffline(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	other := filepath.Join(dir, "other.lock")
	released, err := AcquireOffline(other, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := released.Release(); err != nil {
		t.Fatal(err)
	}
	if released.MatchesOffline(other) {
		t.Fatal("accepted released lock")
	}
	if !held.MatchesOffline(path) || held.MatchesOffline(other) || held.MatchesOffline(filepath.Join(aliasDir, "nested", "cell.db.lock")) {
		t.Fatal("expected only the held lock's direct path to match")
	}
	if (*Lock)(nil).MatchesOffline(path) || (&Lock{}).MatchesOffline(path) {
		t.Fatal("accepted nil or zero lock")
	}
	name := filepath.Join(dir, "no-extension")
	invalid, err := AcquireOffline(name, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer invalid.Release()
	if invalid.MatchesOffline(name) {
		t.Fatal("accepted lock without .lock suffix")
	}
	if err := os.Link(path, filepath.Join(dir, "alias.lock")); err != nil {
		t.Fatal(err)
	}
	if held.MatchesOffline(path) {
		t.Fatal("accepted extra hard link")
	}
	checkOfflineHeld(t, path)
}
